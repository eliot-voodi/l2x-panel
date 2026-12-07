## v2.8.22 — manual Reality fields stay put

Saving protocol presets no longer replaces admin-entered Reality **SNI / Dest / Short ID / keys** with auto-picked camouflage or new random values.

- Form and previously saved values always win.
- Auto-generate keys/short_id only when the field is empty.
- Panel-domain or duplicate SNI → warning only (no silent rewrite).

### After update
Update to **v2.8.22**, set your SNI/Dest again if needed, save presets once.
