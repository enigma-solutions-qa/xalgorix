package enforce

import (
	"time"

	"github.com/xalgord/xalgorix/v4/internal/capability"
)

// ActivityPolicyID names, in the audit log, a call the scan's activity policy
// refused that is neither a shell command nor a request: a typed capability or
// another tool aimed at the scan's own target while the scan is held to passive
// work.
const ActivityPolicyID = "activity.policy"

// AuditPolicyRefusal records such a call. summary is the call's arguments as
// one line. Nothing ran: the policy refuses before the tool is dispatched.
func (e *Enforcement) AuditPolicyRefusal(tool, summary, contextID, reason string) {
	if e == nil {
		return
	}
	e.record(capability.AuditRecord{
		Time:       time.Now().UTC(),
		ContextID:  contextID,
		Capability: ActivityPolicyID,
		Tool:       tool,
		Discipline: "policy",
		Effect:     "unclassified",
		Mode:       "passive",
		Action:     "refuse",
		Status:     "refused",
		Reason:     reason,
		Argv:       []string{RedactCommand(summary)},
	})
}
