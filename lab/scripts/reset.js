'use strict';
// npm run reset → asks the running lab to restore the seed (POST /__lab/reset).
const port = Number(process.env.PORT || process.argv[2] || 3000);
fetch(`http://127.0.0.1:${port}/__lab/reset`, { method: 'POST' })
  .then(async (r) => {
    console.log(r.status, await r.text());
    process.exit(r.ok ? 0 : 1);
  })
  .catch((e) => {
    console.error(`Lab not reachable on port ${port}: ${e.message}`);
    process.exit(1);
  });
