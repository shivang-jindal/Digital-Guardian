# Recording sign-ins to a Google Sheet

Digital Guardian can record each sign-in to a Google Sheet you own. There is no
server in this application and no API key you have to keep secret: the standard
pattern is a small **Google Apps Script** web app that appends a row to your
Sheet. The app POSTs sign-in metadata to it.

## What is recorded

For each sign-in (and each session refresh), one row is appended:

| Column | Value |
|---|---|
| Event | `sign-in`, `session-refresh`, or `test` |
| Timestamp | UTC ISO-8601 |
| Email | The signed-in Google account email |
| Install ID | A non-reversible hash identifying this install |
| App version | The Digital Guardian version |

**Never sent:** passwords, ID tokens, analyses, reports, vault contents, or any
file data. The webhook URL is a bearer capability, so treat it like a password:
do not publish it. It is stored encrypted by the operating system's credential
store and is never shown again in full in the app.

Recording is **off by default** and best-effort: if the request fails, sign-in
still succeeds. This is deliberate — a logging failure must never lock someone
out of a safety tool.

---

## Setup (one time, about 5 minutes)

### Step 1 — Create the Sheet

1. Go to <https://sheets.google.com> and create a new spreadsheet.
2. Name it something like `Digital Guardian Sign-ins`.
3. In the first row, add these headers (one per column):
   `Event` · `Timestamp` · `Email` · `Install ID` · `App Version`

### Step 2 — Add the Apps Script

1. In the Sheet, click **Extensions → Apps Script**.
2. Delete whatever is in the editor and paste this script:

```javascript
/**
 * Digital Guardian sign-in log.
 * Append one row per sign-in. Deploy as a web app to get the /exec URL.
 */
const SHEET_NAME = "Sheet1"; // change if your tab has a different name

function doPost(e) {
  try {
    const data = JSON.parse(e.postData.contents);
    const sheet = SpreadsheetApp.getActiveSpreadsheet().getSheetByName(SHEET_NAME);
    if (!sheet) throw new Error("Sheet not found: " + SHEET_NAME);

    sheet.appendRow([
      data.event || "unknown",
      data.timestamp || new Date().toISOString(),
      data.email || "",
      data.installId || "",
      data.appVersion || "",
    ]);

    return ContentService
      .createTextOutput(JSON.stringify({ ok: true }))
      .setMimeType(ContentService.MimeType.JSON);
  } catch (err) {
    return ContentService
      .createTextOutput(JSON.stringify({ ok: false, error: String(err) }))
      .setMimeType(ContentService.MimeType.JSON);
  }
}

// Optional: lets you open the URL in a browser to confirm it is deployed.
function doGet() {
  return ContentService.createTextOutput("Digital Guardian sign-in log is active.");
}
```

3. Click the **save** icon (Ctrl/Cmd+S).
4. If prompted, authorize the script (it needs permission to edit the Sheet).

### Step 3 — Deploy as a web app

1. Click **Deploy → New deployment**.
2. Click the gear icon next to "Select type" and choose **Web app**.
3. Fill in:
   - **Description:** `Sign-in log`
   - **Execute as:** `Me`
   - **Who has access:** `Anyone`
     (This is required so the desktop app can POST without a Google account. The
     URL itself is the secret — keep it private.)
4. Click **Deploy**, then authorize if prompted.
5. Copy the **Web app URL**. It looks like:
   `https://script.google.com/macros/s/AKfycb....../exec`

### Step 4 — Paste the URL into the app

1. Open Digital Guardian → **Settings → Sign-in log**.
2. Paste the Web app URL and click **Save URL**.
3. Click **Send test event**, then check your Sheet — a `test` row should appear.

From then on, every sign-in is recorded automatically.

---

## Re-deploying after an edit

If you change the script (e.g. the sheet name), the old URL keeps running the
old code. Use **Deploy → Manage deployments → edit (pencil) → Version: New
version → Deploy**. The URL usually stays the same.

## Turning it off / revoking

- In the app: **Settings → Sign-in log → Turn off**. This deletes the stored URL.
- To fully revoke: in Apps Script, **Deploy → Manage deployments → Remove** the
  deployment. The URL stops working immediately.

## Privacy notes

- The Sheet is yours. Anyone with the web app URL can append rows, so do not
  share it. Anyone with access to the Sheet can read who signed in.
- Apps Script web apps run under **your** Google account. Confirm you are
  comfortable storing sign-in emails in that account before enabling this.
- This feature is optional and additive; the app's local-only analysis is
  unchanged whether it is on or off.
