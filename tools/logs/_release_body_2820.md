## v2.8.20 — keep manual Reality SNI/Dest

Reality **SNI** / **Dest** entered in the UI are no longer rewritten to another camouflage host on save/sync.

- Still auto-fixed only when SNI/Dest equals the panel/node domain (broken → Happ n/a).
- Duplicate SNIs across non-direct presets: warning only, values left as typed.
- Preset sync no longer overwrites manual SNI/Dest with inbound-generated mimics.

### After update
Update master to **v2.8.20**. Re-enter your SNI/Dest if a previous heal changed them, then save presets.
