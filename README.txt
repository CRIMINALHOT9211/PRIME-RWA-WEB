PRIME GHOST — ROJGAR WITH ANKIT

Netlify deployment:
1. Upload this ZIP or extract its two files.
2. Keep index.html and rwa_batches.json in the same folder.
3. Deploy the folder to Netlify.

The HTML fetches ./rwa_batches.json. Do not rename the JSON unless you also update JSON_URL in index.html.

Data source: user-provided RWA TXT export.
Batch entries: 145
The export contains 46,255 lectures, 16,058 HLS video URLs and 30,869 PDF URLs.
65 batch TXT files had no lecture records in the supplied export; those batches are retained with empty subject/lecture arrays rather than fabricated data.
JSON size: 14,829,011 bytes (under 50 MB).
