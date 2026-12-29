# Redaction Checklist (Run Before Committing Any Evidence or Report)

- [ ] No real Windows usernames (replace with `student01`, `labadmin01`).
- [ ] No personal laptop/computer names (replace with `LAB-WIN01`).
- [ ] No real user/domain SIDs (`S-1-5-21-...`). Built-in group SID `S-1-5-32-544` is safe to keep.
- [ ] No home, hostel, college, or public IP addresses (use `192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
- [ ] No Wazuh generated passwords, API tokens, certificates, or `client.keys`.
- [ ] No browser address bar showing personal bookmarks, emails, or account avatars.
- [ ] Run `pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Check-Sanitization.ps1`.
- [ ] Inspect `git status` and `git diff --cached` before pushing.
