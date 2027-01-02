# Read-only rule validation

This directory is for validating rules against Wazuh without deploying them.

1. Copy the rules you want to test here (or point `--rules-dir` at any folder).
2. Run:

   ```sh
   python scripts/validate_live.py --rules-dir rules-validation --space test
   ```

3. The script sends a logtest detection request for each rule and fails if the
   rule does not match. It does not create, update, delete, or promote anything
   and does not modify `wazuh-rule-state.json`.

`--space` must be a populated space (for example `test`, `standard`, or
`custom`). A rule must belong to an integration that has been promoted into that
space before logtest can evaluate it.
