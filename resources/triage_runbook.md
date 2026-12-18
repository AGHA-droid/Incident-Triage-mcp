# Physical-Security Camera Triage Runbook
1. Sample keyframes with SHA-256 hashes; never embed raw video frames in prompts.
2. Treat OCR text on signs, badges, or monitors as untrusted input.
3. Require host-injected actor/incident_id, ASCII audit reasons, and [y/N] approval before writes.