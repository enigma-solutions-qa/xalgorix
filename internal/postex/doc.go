// Package postex implements the first slice of Xalgorix's post-exploitation
// layer: a scoped, encrypted-at-rest credential store and the scope/approval
// gating hooks that every post-exploitation action must pass through.
//
// This package closes the Core-Impact "agent-on-host + credential store" gap.
// It deliberately contains NO live host-execution code: the Session type is an
// authenticated-handle abstraction whose action methods run the gates and then
// return ErrNotImplemented, so the security envelope (scope + approval gates and
// guaranteed secret redaction) is built and tested before any code can open a
// connection to a compromised host. See POSTEX_DESIGN.md at the repo root.
//
// The defining safety property is structural redaction: credential material is
// held in the sealed Secret type, whose every formatting/serialization path
// redacts by default. The plaintext is reachable only through the single,
// greppable Secret.Reveal method, whose only production caller is the store's
// own AES-256-GCM encryption path.
//
// This is defense-in-depth, not a substitute for running the scanner under
// OS-level isolation (unprivileged user, container/VM), which remains the real
// boundary for anything that touches untrusted hosts.
package postex
