package ws

// ReportRolledBack tells the platform that an update was undone (VULN-23 C). It is the ordinary update_result frame with
// status "failed": nothing new on the wire, so the backend judges it like any failed update.
func (c *Client) ReportRolledBack(tried, restored, reason string) {
	c.sendUpdateResult("failed", restored, tried, "rolled back: "+reason)
}
