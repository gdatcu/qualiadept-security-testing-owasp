# examples/ – scripturile curl din curs

- `source "$(dirname "$0")/../_lib.sh"` → `BASE` (implicit `http://localhost:3000`), `login <email> <parola>` (afișează JWT-ul), `show <comandă>` (afișează `$ comandă` + rezultatul), `lab_reset`, `b64url`.
- Rulare locală: `BASE=http://localhost:3001 bash examples/s4/bola.sh`
- În CI (`transcripts.yml`) fiecare `examples/s*/*.sh` rulează pe ambele moduri; artefactul `transcripts` conține `s<N>/<script>.vulnerable.txt` și `s<N>/<script>.secure.txt`.
- Reguli: doar `curl`/`bash`/`sed`/`grep` (fără `jq`), payload-uri de detecție nedistructive, `lab_reset` la început.
