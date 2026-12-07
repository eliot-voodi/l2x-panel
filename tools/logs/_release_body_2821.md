## v2.8.21 — client group switch replaces, does not append

Changing a client group in the edit form only updated `group_id` and left the old id in `group_ids[]`, so the list showed «123, root».

### Fix
- Client save uses `set_client_group_ids([selected])` — one group from the UI select.
- Group delete removes the id from every client's `group_ids[]`, not only `group_id`.

### After update
Update to **v2.8.21**. Re-save affected clients once, or they keep the old dual membership until edited.
