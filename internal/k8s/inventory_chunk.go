package k8s

// Snapshot assembly: limits, sorting, the in-memory budget and size-capped chunks (cluster-inventory-design.md §4.6,
// decision D-05). Records are marshalled ONCE into their compact JSON; chunk bodies are then concatenated from those
// bytes, so the size accounting is exact and a record is never split across chunks.

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
)

// snapshotBudgetBytes is the in-memory budget of one snapshot; a package var so a test can shrink it.
var snapshotBudgetBytes = maxSnapshotBytes

// snapshot is the finished, limit-checked state of one cycle: typed records (for the content hash) and the same records
// as compact JSON (for the chunks), section by section in the same order.
type snapshot struct {
	Results map[string]*sectionResult
	Encoded map[string][][]byte
	Bytes   int // sum of all encoded records
}

// buildSnapshot applies the §4.6.4 limits to every section, marshals the records and keeps the whole under the 24 MiB
// in-memory budget by cutting the largest section's tail (it then becomes `partial`, so nothing is swept for it).
// Missing sections are filled in as disabled.
func buildSnapshot(results map[string]*sectionResult) (*snapshot, error) {
	snap := &snapshot{Results: results, Encoded: map[string][][]byte{}}
	for _, name := range inventorySectionOrder {
		r := results[name]
		if r == nil {
			r = &sectionResult{Status: invDisabled}
			results[name] = r
		}
		r.applyLimits(name)
		enc, err := encodeSection(name, r)
		if err != nil {
			return nil, err
		}
		snap.Encoded[name] = enc
		snap.Bytes += sumLen(enc)
	}
	for snap.Bytes > snapshotBudgetBytes {
		largest, largestBytes := "", 0
		for _, name := range inventorySectionOrder {
			if b := sumLen(snap.Encoded[name]); b > largestBytes {
				largest, largestBytes = name, b
			}
		}
		if largest == "" {
			break
		}
		enc := snap.Encoded[largest]
		// Drop a tenth of the section at a time (at least one record) until the snapshot fits.
		drop := len(enc) / 10
		if drop < 1 {
			drop = 1
		}
		keep := len(enc) - drop
		for _, b := range enc[keep:] {
			snap.Bytes -= len(b)
		}
		snap.Encoded[largest] = enc[:keep]
		r := results[largest]
		r.truncateRecords(largest, keep)
		r.Status = invPartial
		r.Reason = addReason(r.Reason, reasonTruncated)
	}
	return snap, nil
}

func sumLen(bs [][]byte) int {
	n := 0
	for _, b := range bs {
		n += len(b)
	}
	return n
}

// encodeSection marshals every record of a section to compact JSON.
func encodeSection(name string, r *sectionResult) ([][]byte, error) {
	if !carriesRecords(r.Status) {
		return nil, nil
	}
	out := make([][]byte, 0, r.recordCount(name))
	var firstErr error
	r.forEachRecord(name, false, func(rec any) {
		b, err := marshalCompact(rec)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return
		}
		out = append(out, b)
	})
	return out, firstErr
}

// Records returns the total number of records the snapshot sends.
func (s *snapshot) Records() int {
	n := 0
	for _, name := range inventorySectionOrder {
		if r := s.Results[name]; r != nil && carriesRecords(r.Status) {
			n += r.Records
		}
	}
	return n
}

// buildBegin renders the begin request body. The content hash covers the final (limit-checked) snapshot.
func buildBegin(snapshotID, collectedAt, clusterUID, kubernetesVersion, agentVersion string, f nsFilter, snap *snapshot, chunks int, contentHash string) ([]byte, error) {
	b := wireBegin{
		Protocol:    inventoryProtocol,
		Phase:       invPhaseBegin,
		SnapshotID:  snapshotID,
		CollectedAt: collectedAt,
		Cluster:     wireCluster{UID: clusterUID, KubernetesVersion: kubernetesVersion},
		Agent:       wireAgent{Version: agentVersion},
		NamespaceFilter: wireNamespaceFilter{
			Mode: f.Mode(), AllowCount: len(f.Allow), DenyCount: len(f.Deny), Hash: f.Hash(),
		},
		Chunks:      chunks,
		ContentHash: contentHash,
	}
	for _, name := range inventorySectionOrder {
		r := snap.Results[name]
		st := b.Sections.set(name)
		*st = wireSectionState{Status: r.Status, Reason: r.Reason}
		if carriesRecords(r.Status) {
			st.Records = r.Records
		}
		if name == secWorkloads {
			c := 0
			if carriesRecords(r.Status) {
				c = r.Containers
			}
			st.Containers = &c
		}
	}
	body, err := marshalCompact(b)
	if err != nil {
		return nil, err
	}
	if len(body) > maxBeginBytes {
		return nil, fmt.Errorf("begin request is %d bytes, over the %d byte limit", len(body), maxBeginBytes)
	}
	return body, nil
}

// buildCommit renders the commit request body.
func buildCommit(snapshotID string) ([]byte, error) {
	return marshalCompact(wireCommit{Protocol: inventoryProtocol, Phase: invPhaseCommit, SnapshotID: snapshotID})
}

// errTooManyChunks is returned when the snapshot would need more than limitChunks requests: the cycle is aborted.
var errTooManyChunks = errors.New("snapshot needs more than the maximum number of chunks")

// buildChunks splits the snapshot into chunk request bodies of at most budget bytes. Sections are laid out in canonical
// order and records in their sorted order; a record is never split, so a workload's containers always travel together.
func buildChunks(snapshotID string, snap *snapshot, budget int) ([][]byte, error) {
	var (
		chunks  [][]byte
		cur     = map[string][][]byte{}
		curSize int
		curAny  bool
	)
	head := func(index int) int {
		// {"protocol":1,"phase":"chunk","snapshotId":"<id>","index":N}
		return len(`{"protocol":1,"phase":"chunk","snapshotId":"`) + len(snapshotID) + len(`","index":`) + len(strconv.Itoa(index)) + 1
	}
	start := func() { cur, curSize, curAny = map[string][][]byte{}, head(len(chunks)), false }
	flush := func() {
		if !curAny {
			return
		}
		var buf bytes.Buffer
		buf.Grow(curSize)
		buf.WriteString(`{"protocol":1,"phase":"chunk","snapshotId":"`)
		buf.WriteString(snapshotID)
		buf.WriteString(`","index":`)
		buf.WriteString(strconv.Itoa(len(chunks)))
		for _, name := range inventorySectionOrder {
			recs := cur[name]
			if len(recs) == 0 {
				continue
			}
			buf.WriteString(`,"` + name + `":[`)
			for i, r := range recs {
				if i > 0 {
					buf.WriteByte(',')
				}
				buf.Write(r)
			}
			buf.WriteByte(']')
		}
		buf.WriteByte('}')
		chunks = append(chunks, buf.Bytes())
	}
	start()
	for _, name := range inventorySectionOrder {
		for _, rec := range snap.Encoded[name] {
			cost := len(rec)
			if len(cur[name]) == 0 {
				cost += len(`,"`+name+`":[`) + 1 // key, opening and closing bracket
			} else {
				cost++ // comma
			}
			if curAny && curSize+cost > budget {
				flush()
				if len(chunks) > limitChunks {
					return nil, errTooManyChunks
				}
				start()
				cost = len(rec) + len(`,"`+name+`":[`) + 1
			}
			if curSize+cost > budget && !curAny {
				return nil, fmt.Errorf("a single %s record is %d bytes, over the %d byte chunk budget", name, len(rec), budget)
			}
			cur[name] = append(cur[name], rec)
			curSize += cost
			curAny = true
		}
	}
	flush()
	if len(chunks) > limitChunks {
		return nil, errTooManyChunks
	}
	return chunks, nil
}
