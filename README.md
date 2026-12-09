# Order Follow-up Board

Live TNA (Time & Action) board for order follow-up, hosted on GitHub Pages.

- `index.html`: the board (password screen, filters, order cards, milestone board, PO details)
- `data.enc.json`: order data, **encrypted** (AES-256-GCM, key from PBKDF2-SHA256). Unreadable without the password.
- `tools/board.mjs`: encrypt / decrypt the data

## Updating data

```bash
node tools/board.mjs decrypt <password>   # -> data/board.json (never committed)
# edit data/board.json
node tools/board.mjs encrypt <password>   # -> data.enc.json
git add data.enc.json && git commit -m "Update orders" && git push
```

`data/board.json` is listed in `.gitignore`, so the readable data never reaches GitHub.

## Data format (data/board.json)

- `milestones`: name, `days` before PCD, stream, default responsible, rule
- `orders`: id, buyer, style, qty, `pcd` (YYYY-MM-DD or null), `photo` (data URL), `tasks`, `pos`
  - `tasks`: `{ "m": milestone name, "actual": "YYYY-MM-DD" | "done", "remark": "", "plan": optional override }`
  - Only milestones listed in an order's `tasks` apply to it (others show as "not needed").

Status rules match the TNA sheet: plan = PCD - days; Done / Done late / Delayed / Due in 3 days / Pending / Waiting for PCD.
