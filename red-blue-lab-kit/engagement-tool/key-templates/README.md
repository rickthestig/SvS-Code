Key-file templates (`openai-compatible.txt`: any OpenAI-compatible endpoint; see the lab kit README). Copy one to `../keys/<name>.txt` (or `../attacker.txt` / `../defender.txt`) and put the
API key on the last line. Real key files are ignored by the hub (`.aihubignore`) and by git; never commit them.
Keep the `# model:` line pinned to an exact id and, for Mistral Large 4, `# reasoning-effort: low`:
`engagement.py start` refuses unpinned key files (see README "Running a round").
