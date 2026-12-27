# EDS-360 Command Center

Internal PWA & command center for **Emerging Defense Solutions** (`eds-360.com`) covering:
- Subdomain ecosystem: `cyber.eds-360.com`, `defense.eds-360.com`, `nps.eds-360.com`, `asm.eds-360.com`, `hive.eds-360.com`
- Post automation studio with HeyCatch-style visibility scoring & OPSEC/security guardrails
- Unified requests & monitoring inbox
- Customer base CRM & audience intel hub

## Cloudflare Pages Deployment
1. Go to **Cloudflare Dashboard > Workers & Pages > Create > Pages > Connect to Git**.
2. Select `afrodojo/eds-360-command-center`.
3. Use build preset **None**, build command *(empty)*, output directory `/`.
4. Under **Custom Domains**, attach your chosen subdomain on `eds-360.com`.
