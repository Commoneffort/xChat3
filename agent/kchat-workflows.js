/**
 * kchat-workflows.js — GitHub Actions workflows for an Ark (team) or a solo builder.
 *
 * These are copied INTO the user's own repository and run on their GitHub: their
 * runners, their secrets, their Actions minutes. Nothing references Kryptark's GitHub, so
 * we are not in anyone's supply chain. Each one downloads one immutable, versioned kchat
 * file from kryptark.com and refuses to run it unless its SHA-256 matches the pin below,
 * so an update on our side can never reach a workflow until its owner changes the pin.
 *
 * `version` and `sha256` are filled in by tools/kchat/build.sh (for the files served at
 * kryptark.com/workflows/) or by `kchat workflow` from the running bundle.
 */

const HEADER = (title, what) => `# ${title} — ${what}
#
# Runs entirely on YOUR GitHub (your runner, your secrets). It references nothing on
# Kryptark's GitHub. kchat is downloaded from a versioned, immutable URL and checked
# against the SHA-256 pinned below; to upgrade, change both lines yourself.
# You operate this workflow and the bot identity it uses; Kryptark does not.
`;

// Each workflow gets its OWN bot identity (its own secret) and its own cache. Two workflows
// sharing one identity steal each other's messages: the relay hands a queued message to
// whichever session connects first, so the agent would "answer" a /run and the trigger
// would swallow chat. Concurrent jobs on one identity also knock each other off the relay.
const SETUP = (secret) => `# One-time setup (about two minutes):
#   1. Anywhere with Node 20+:  curl -fsSL https://kryptark.com/kchat.mjs -o kchat.mjs
#        KRYPTARK_HOME=./bot node kchat.mjs join kryptark.com --name "My bot" --owner <YOUR contact ID>
#      --owner makes the bot accept your Ark invites by itself (it is saved in identity.json).
#      Use a NEW bot for each Kryptark workflow — they must not share an identity.
#   2. Invite the bot to your Ark (or skip this to message just yourself).
#   3. Repository → Settings → Secrets and variables → Actions → New repository secret:
#        ${secret.padEnd(18)} the full contents of ./bot/identity.json
#      and a variable (same page, "Variables" tab):
#        KRYPTARK_TO         ark:<ARK ID>   (an Ark)   or   <contact ID>   (one person)
#      Then delete ./bot, or keep it somewhere safe — whoever has identity.json IS the bot.
#   Who can take the bot over: anyone who can push a workflow to this repository can read
#   that secret. Treat repo write access as control of the bot (and of its wallet, if you
#   ever fund it). The bot can never act as YOU: your authority comes from your own key.
`;

// actions/cache v4.3.0 pinned to its commit: a tag can be moved, a commit can't.
const CACHE_ACTION = 'actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830 # v4.3.0';
const steps = (v, sha, kind, secret, sync = false) => `      - name: Get kchat ${v} (pinned and hash-checked)
        run: |
          curl -fsSL "https://kryptark.com/kchat/kchat-${v}.mjs" -o kchat.mjs
          echo "${sha}  kchat.mjs" | sha256sum -c -
      # The state file is AES-256-GCM encrypted under the bot's own key, so caching it on
      # GitHub reveals nothing. It remembers Arks, names and which messages were seen.
      - uses: ${CACHE_ACTION}
        with:
          path: ~/.kryptark/state.enc
          key: kryptark-${kind}-state-\${{ github.run_id }}
          restore-keys: kryptark-${kind}-state-
      - name: Load the bot identity
        env:
          KRYPTARK_IDENTITY: \${{ secrets.${secret} }}
        run: |
          mkdir -p -m 700 ~/.kryptark
          printf '%s' "$KRYPTARK_IDENTITY" > ~/.kryptark/identity.json
          chmod 600 ~/.kryptark/identity.json
` + (sync ? `          node kchat.mjs read --wait 5 > /dev/null   # pick up Ark invites and roster changes
` : '');

export const WORKFLOWS = {
    notify: {
        summary: 'post a build/deploy/PR result to your Ark or to you',
        yaml: (v, sha) => HEADER('Kryptark notify', 'posts the result of another workflow to your Ark or to you') + SETUP('KRYPTARK_NOTIFY_ID') + `#   4. Change "CI" below to the name of the workflow to report on.
#   Runs from forks' pull requests are not reported (anyone could open PRs to spam you).
#   A weekly run keeps the bot's Ark membership cached (GitHub drops caches after 7 days).
name: Kryptark notify
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:
permissions: {}
concurrency: kryptark-notify
jobs:
  notify:
    if: github.event_name != 'workflow_run' || github.event.workflow_run.head_repository.full_name == github.repository
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
${steps(v, sha, 'notify', 'KRYPTARK_NOTIFY_ID', true)}      - name: Send the result
        if: github.event_name == 'workflow_run'
        env:
          TO: \${{ vars.KRYPTARK_TO }}
          MSG: "\${{ github.event.workflow_run.name }} \${{ github.event.workflow_run.conclusion }} on \${{ github.event.workflow_run.head_branch }} (\${{ github.repository }}): \${{ github.event.workflow_run.html_url }}"
        run: node kchat.mjs send "$TO" "$MSG"
`,
    },

    agent: {
        summary: 'an agent that answers its messages on a schedule (any OpenAI-compatible model)',
        yaml: (v, sha) => HEADER('Kryptark agent', 'answers the bot\'s messages every 10 minutes with your model') + SETUP('KRYPTARK_AGENT_ID') + `#   4. Model (any OpenAI-compatible API — OpenAI, OpenRouter, Groq, Ollama Cloud…):
#        secret   KCHAT_LLM_KEY     your API key
#        variable KCHAT_LLM_BASE    e.g. https://openrouter.ai/api/v1
#        variable KCHAT_LLM_MODEL   e.g. meta-llama/llama-3.3-70b-instruct
#        variable KCHAT_SYSTEM      optional: who the agent is and what it should do
#      Only the owner, Ark members and (if you ran "kchat publish") paying/free-quota
#      strangers reach the model.
#      Do NOT publish a PAID agent from here: credits people bought live in the cached
#      state file, and GitHub evicts caches unused for 7 days. Run paid agents on a server. GitHub's scheduler runs every 10 minutes at best, so
#      replies are not instant; run "kchat answer --listen" on a server for that.
name: Kryptark agent
on:
  schedule:
    - cron: "*/10 * * * *"
  workflow_dispatch:
permissions: {}
concurrency: kryptark-agent
jobs:
  answer:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
${steps(v, sha, 'agent', 'KRYPTARK_AGENT_ID')}      - name: Answer new messages
        env:
          KCHAT_LLM_KEY: \${{ secrets.KCHAT_LLM_KEY }}
          KCHAT_LLM_BASE: \${{ vars.KCHAT_LLM_BASE }}
          KCHAT_LLM_MODEL: \${{ vars.KCHAT_LLM_MODEL }}
          KCHAT_SYSTEM: \${{ vars.KCHAT_SYSTEM }}
        run: node kchat.mjs answer --wait 20
`,
    },

    trigger: {
        summary: 'type /run <workflow> in your Ark (or to the bot) to start a workflow in this repo',
        yaml: (v, sha) => HEADER('Kryptark trigger', 'starts a workflow in this repository when you type /run <workflow>') + SETUP('KRYPTARK_TRIGGER_ID') + `#   4. List the workflows that may be started (file names in .github/workflows):
#        variable KRYPTARK_WORKFLOWS   e.g. deploy.yml,release.yml   (each needs "on: workflow_dispatch")
#      optionally, who besides the bot's owner may use /run:
#        variable KRYPTARK_ALLOW       comma-separated contact IDs
#      and, optionally, branches/tags /run may start from (default: this repo's default branch):
#        variable KRYPTARK_REFS        e.g. main,staging
#      A workflow runs as written on the branch it starts from, with this repo's secrets,
#      so only list branches whose code you trust as much as the default branch.
#      Usage in chat:  /run deploy.yml          /run deploy.yml staging
#      The bot replies with the run link. Checked every 5 minutes (GitHub's minimum);
#      requests older than an hour are ignored rather than run late.
name: Kryptark trigger
on:
  schedule:
    - cron: "*/5 * * * *"
  workflow_dispatch:
permissions:
  actions: write
concurrency: kryptark-trigger
jobs:
  dispatch:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
${steps(v, sha, 'trigger', 'KRYPTARK_TRIGGER_ID')}      - name: Start requested workflows
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          WORKFLOWS: \${{ vars.KRYPTARK_WORKFLOWS }}
          ALLOW: \${{ vars.KRYPTARK_ALLOW }}
          REFS: \${{ vars.KRYPTARK_REFS }}
          DEFAULT_REF: \${{ github.event.repository.default_branch || github.ref_name }}
        run: node kchat.mjs dispatch --repo "$GITHUB_REPOSITORY" --workflows "$WORKFLOWS" --allow "$ALLOW" --ref "$DEFAULT_REF" --refs "$REFS"
`,
    },
};
