# Thai PDPA Personal AI Safety Guide (ตัวอย่างคู่มือการใช้ AI อย่างปลอดภัยตาม PDPA)

## 1. Personal Data Protection / การคุ้มครองข้อมูลส่วนบุคคล
When using AI assistants on your personal PC, sensitive Thai personal identifiers are automatically masked before leaving your computer:
- **Thai National ID (เลขบัตรประชาชน 13 หลัก):** Automatically masked with partial preservation (e.g., `1-XXXX-XXXXX-56-1`).
- **Thai Mobile Number (เบอร์โทรศัพท์มือถือ):** Masked to keep prefix and last 4 digits (e.g., `081-***-5678`).
- **Bank Accounts & Credit Cards (เลขบัญชีธนาคารและบัตรเครดิต):** Masked to keep only the last 4 digits.
- **API Keys & Private Keys (รหัสผ่าน / API Key / Private Key):** Strictly blocked from leaving your PC.

## 2. Local Knowledge Base / คลังความรู้บนเครื่องของคุณ
Put your personal notes, PDFs, Markdown files, or approved public web docs into `./knowledge_base/`.
Every document is cleaned, chunked, PII-masked, and screened against `policy-v1.0.0` before entering the local SQLite search index.

## 3. Best Practices / แนวทางปฏิบัติที่ดี
- Prefer **Local Ollama** (`local-ollama`) for 100% offline private documents.
- Use **Tencent Cloud TokenHub**, **OpenRouter**, **Cloudflare Workers AI**, or **Amazon Bedrock (`ap-southeast-7`)** when you want cloud speed with automatic PDPA masking.
- If you subscribe to **True AI Hub Personal**, use the **Safe Companion** tab in `/personal` to scrub PII and attach local RAG citations before pasting into the True AI Hub app.
