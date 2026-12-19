Screenshots are generated, not hand-made, so they always match the code:

```bash
python samples/prepare.py && python scripts/seed_demo.py          # demo organization with real scanner output
cd backend && uvicorn app.main:app &                              # API on :8000
cd ../frontend && npm run build && npm start &                    # UI on :3000
cd ../e2e && npm i && npx playwright install chromium && npx playwright test screenshots.spec.ts
```
Then reference the images in the main README. They were not produced in the original development sandbox (no browser available).
