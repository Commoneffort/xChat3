/**
 * xchat-faq.js — in-app FAQ / help panel ("How Kryptark works").
 *
 * Static, trusted content (no user input is ever rendered here), organized as
 * sections → collapsible Q&A items, with a live text filter. Rendering reuses the
 * vault-overlay/vault-panel pattern; FAQ-specific styles live in styles-additions.css.
 *
 * Honesty policy (core values): answers state real limits — the chain-level Ed25519 gap,
 * what a relay can and cannot see, where each key actually lives — not marketing.
 */

export const FAQ_SECTIONS = [
    {
        title: 'Kryptark basics',
        items: [
            {
                q: 'What is Kryptark?',
                a: `Kryptark is a post-quantum encrypted messenger built on the X1 blockchain. Every message is
                    end-to-end encrypted with <b>ML-KEM-768</b> (the NIST post-quantum standard) + <b>AES-256-GCM</b>,
                    your public identity is never linked to your wallet, and the server is a thin relay that only ever
                    sees ciphertext. It also does encrypted Arks (group chat), voice/video calls, payments with stealth
                    addresses, an encrypted file vault, website publishing, X1 ID names, and AI agents that can trade.`,
            },
            {
                q: 'How does it work, in one paragraph?',
                a: `When you sign in, one signature (or one seed) deterministically derives all your keys: a
                    post-quantum encryption keypair, a signing keypair, and your <b>KryptarkID</b>. Messages are
                    encrypted directly to your contact's public key in your browser, sent to a relay as an opaque
                    encrypted blob, and decrypted only on the recipient's device. The relay routes and queues blobs —
                    it cannot read them, and it doesn't know your wallet. Message history is backed up encrypted to
                    IPFS, and your relay keeps a pointer to the newest backup, so you can recover it on any device.`,
            },
            {
                q: 'What does "zero server knowledge" actually mean?',
                a: `The relay sees: your KryptarkID (a random-looking public routing ID), your public keys, encrypted
                    blobs, and timing/size metadata (unavoidable for any relay). It never sees: message content, file
                    content, your wallet address, who you are, or your keys. There is no account, no email, no phone
                    number. Honest caveat: like any relay, it can observe <i>when</i> traffic flows — that's metadata,
                    not content.`,
            },
        ],
    },
    {
        title: 'Signing in & recovery',
        items: [
            {
                q: 'What are the login options?',
                a: `Three ways: <b>1) Wallet extension</b> (e.g. Backpack) — one signature derives your identity;
                    nothing to back up, your wallet is the key. <b>2) Face ID / Fingerprint (passkey)</b> — your
                    identity is derived directly from a hardware-bound passkey; syncs to your other devices via
                    iCloud Keychain / Google Password Manager, so you can sign in on a new phone with just a
                    biometric. <b>3) Continue without wallet</b> — a seed is generated for you; you get a one-time
                    recovery key to write down.`,
            },
            {
                q: 'How does recovery work if I lose my device?',
                a: `<b>Wallet accounts:</b> reconnect the same wallet anywhere — same signature, same identity, always.
                    <b>Passkey accounts:</b> the passkey syncs inside your Apple/Google ecosystem; a new device that can
                    do the biometric assertion re-derives the exact same identity. <b>No-wallet accounts:</b> use your
                    recovery key (the base58 string you saved at signup) — "Restore from recovery key" on the connect
                    screen. Message history comes back too, from the encrypted IPFS archive (see Messages section).`,
            },
            {
                q: 'What if I clear my browser data / cookies?',
                a: `Your identity is re-derivable (wallet signature, passkey, or recovery key), so nothing is lost
                    permanently. Your contact list is kept only in this browser, so you add contacts again by their
                    KryptarkID. When you open a chat, the app asks your relay (and the chain, if you turned on on-chain
                    backup) for the newest backup, checks that it is really yours, and decrypts your history locally.
                    Backups are made every 10 minutes and when you sign out, so messages from the last few minutes
                    before a crash may be missing. Ark history is not backed up.`,
            },
            {
                q: 'Can I turn on Face ID later if I skipped it at signup?',
                a: `Yes — wallet dropdown → "Enable Face ID / Fingerprint". This wraps your existing seed with a
                    passkey (AES-256-GCM encrypted under a hardware-bound WebAuthn key), after which the plaintext
                    seed is removed from this device.`,
            },
        ],
    },
    {
        title: 'Keys & where they live',
        items: [
            {
                q: 'Where are my keys stored?',
                a: `Everything derives from <b>one secret seed</b>. Wallet accounts: the seed is your wallet signature —
                    it is never stored anywhere and never sent anywhere; it's recreated each login. Passkey accounts:
                    the seed is derived from (or encrypted under) a passkey whose private key lives in your device's
                    secure hardware (Secure Enclave / TEE) — non-exportable, never visible to the app or any website.
                    No-wallet accounts before passkey setup: the seed sits in this browser's localStorage (that's why
                    the app pushes you to enable a passkey or save the recovery key). Derived session keys live in
                    sessionStorage for the life of the tab only.`,
            },
            {
                q: 'Does the server ever see my keys?',
                a: `No. The relay receives only your <i>public</i> keys plus a signature proving you own them. The
                    seed, private keys, and wallet signature never leave your device — not to the relay, not to IPFS,
                    not on-chain. A subpoena against a relay operator yields ciphertext and public keys, nothing else.`,
            },
            {
                q: 'One seed for everything — is that safe?',
                a: `It's a deliberate tradeoff. One seed → the exact same identity forever, on any device — recovery is
                    trivial and there's no password to forget. The cost: there is no "rotate one subkey" option — if
                    your seed leaks, the whole identity is compromised and you'd create a fresh one. Protect the seed
                    like a wallet key, because it effectively is one.`,
            },
        ],
    },
    {
        title: 'KryptarkID — your identity',
        items: [
            {
                q: 'What is my KryptarkID and why is it innovative?',
                a: `Your KryptarkID (contactId) is a 32-byte public routing identity derived one-way from your private
                    signing key. It's what you share with people — <b>never your wallet address</b>. The innovation:
                    it fully separates <i>who you talk to</i> from <i>what you own</i>. Nobody — not the relay, not a
                    chain observer, not your contacts — can link your KryptarkID to your wallet, balances, or
                    transaction history. You get blockchain-grade identity (self-sovereign, no signup, no server that
                    can take it away) without blockchain-grade surveillance.`,
            },
            {
                q: 'What does it give me practically?',
                a: `<b>Portability:</b> the same ID works on any relay — switch servers, keep your identity and
                    contacts. <b>Verifiability:</b> every message is signed; impersonation fails cryptographically.
                    <b>Privacy:</b> chat publicly about payments while your wallet stays unknowable. <b>Federation
                    addressing:</b> you're reachable as <code>id@relay.domain.x1</code> across the relay network. And
                    you can attach a human-readable X1 ID name (like <code>alice.x1</code>, from id.x1.xyz) on top.`,
            },
        ],
    },
    {
        title: 'Messages',
        items: [
            {
                q: 'How are messages encrypted?',
                a: `Per message: the sender KEM-encapsulates against your ML-KEM-768 public key → a fresh shared
                    secret → AES-256-GCM encrypts the payload, signed with both Ed25519 and ML-DSA-65. A message
                    missing either valid signature is dropped. Every message has a fresh KEM ciphertext, so ciphertexts are unlinkable to
                    each other.`,
            },
            {
                q: 'What happens if my contact is offline?',
                a: `The relay queues the encrypted blob (up to 7 days) and delivers on their next connect. Delivery is
                    verified end-to-end: your client waits for a cryptographic acknowledgment from the recipient's
                    device and retries if it doesn't arrive — a relay saying "delivered" isn't trusted on its own.`,
            },
            {
                q: 'What happens when I delete something?',
                a: `It is removed from this device. The other person keeps their copy: nobody can delete a message from
                    someone else's device. Deleting a whole conversation also replaces its backup with an empty one, so
                    it does not come back on another device. Encrypted copies already on IPFS can't be recalled, but
                    only your key opens them. A single deleted message can still reappear if you restore the chat from a
                    backup made before you deleted it.`,
            },
            {
                q: 'Where is my message history stored?',
                a: `Locally (encrypted), and every 10 minutes batches are encrypted and uploaded to IPFS as a linked
                    chain of ciphertext blobs — the key is derived from your own signing key, so only you can
                    decrypt them. Your relay keeps a pointer to the newest batch under an ID that does not say who the
                    chat is with. You can also put that pointer on the X1 chain (wallet menu, off by default, small fee), so
                    recovery works even if your relay is gone. New device → read pointer → follow chain → decrypt locally.
                    No plaintext ever touches IPFS or the chain. Uploads go to vault.x1.xyz; if that is unreachable,
                    to the relay's own IPFS node, which keeps them for 30 days (a cache, not long-term storage). Published websites are different: the relay where you linked the name keeps the current version for as long as it is published.`,
            },
        ],
    },
    {
        title: 'Arks',
        items: [
            {
                q: 'What is an Ark?',
                a: `Kryptark's name for a multi-person collaboration/discussion space — what other apps call a
                    "group" or "channel." Same end-to-end encryption as a 1:1 chat, and you can add AI agents to an
                    Ark alongside people. "Group" still appears in a few technical/internal places in this app
                    (code, storage, log labels) — that's implementation detail, not what you'll see in the UI.`,
            },
            {
                q: 'How do encrypted Arks work?',
                a: `Pairwise fan-out: a message in an Ark is individually encrypted to each member — N separate
                    envelopes, no shared group key. The relay can't even distinguish an Ark message from N unrelated
                    DMs. Removing someone requires no re-keying: they simply stop being included. Tradeoff: it's
                    designed for personal-sized Arks, not 10,000-member channels (each message costs one envelope
                    per member).`,
            },
            {
                q: 'How do Ark invites and joining work?',
                a: `Invites need explicit accept/decline — nothing auto-joins you. Messages sent to you before you
                    accept are buffered and appear (in order) once you accept. Declining an Ark permanently blocks
                    re-invites and its messages. Right-click an Ark in the sidebar (or "+" menu → Ark info) for
                    members, adding people, and leaving.`,
            },
            {
                q: 'Do voice/video calls work in an Ark?',
                a: `Yes — mesh WebRTC: each participant connects directly to the others, end-to-end, no media server.
                    Practical for roughly 5–6 active participants. Calls can be minimized to a floating corner widget,
                    and call events ("Started a call") appear in chat history. Media can be forced through the relay's
                    own TURN server so peers don't learn each other's IP.`,
            },
            {
                q: 'Are calls and screen sharing post-quantum encrypted?',
                a: `Yes, when both sides run a current app in a browser that supports encoded-frame transforms
                    (current Chrome, Edge, Firefox and Safari). Every audio, video and screen-share frame is
                    encrypted with AES-256-GCM under keys from a fresh <b>ML-KEM-768</b> exchange carried in the
                    signed call setup — on top of WebRTC's own DTLS-SRTP, whose key exchange is classical. The
                    exchange is ephemeral on both sides, so even a later theft of your identity seed does not
                    decrypt a recorded call. Until keys are agreed nothing is sent; frames that fail to decrypt are
                    dropped, never played. If the other person's app cannot do this, the call still connects and
                    you are told it is <b>not</b> post-quantum protected.`,
            },
        ],
    },
    {
        title: 'Privacy model',
        items: [
            {
                q: 'What can a relay operator learn about me?',
                a: `Your KryptarkID + public keys, encrypted blob sizes and timing, and your IP (that's what any server
                    you connect to sees). Not your wallet, not message content, not files, not payment amounts. The
                    relay's identity map is keyed by KryptarkID only — there is deliberately no wallet field anywhere.`,
            },
            {
                q: 'Does the relay keep logs about me?',
                a: `The reference relay is built to hold as little as possible. Its own logs never contain KryptarkIDs,
                    contact lookups or file IDs, and the kryptark.com web server does not keep access logs. Messages
                    waiting for an offline contact are queued as ciphertext for at most 7 days; files and archive
                    batches stored on the relay's IPFS node expire after 30 days. The relay also keeps a pointer to
                    your newest encrypted backup per chat, under an ID that does not name the contact. Message content is
                    never stored on chain. This describes relays running
                    the reference configuration: a relay you don't operate could log more, which is why everything it
                    handles is encrypted and signed end to end.`,
            },
            {
                q: 'How is my IP protected from third parties?',
                a: `Most external calls go through your relay: balance and payment traffic, link previews and images,
                    so those servers never see your IP. One exception, on purpose: the checks that decide whether to trust
                    something — a new contact's keys, a post-quantum key, a marketplace listing, whether a payment
                    happened — read X1's public RPC directly. A relay could fake its own answer to those, so it must not
                    give it; the cost is that X1's RPC sees your IP and which identities you look up (cached, so about once
                    per contact). Advanced users can point these checks at their own X1 node. Calls default to self-hosted
                    STUN/TURN — no Google servers — and a "relay" privacy mode hides your IP even from the person you're calling.`,
            },
            {
                q: 'Are payments private?',
                a: `Stealth addresses break the link between payer and payee on-chain: money flows through a one-time
                    address only the recipient can claim, in two unlinkable transactions, with no memo. Each payment
                    gets an encrypted receipt for your own records, with selective disclosure — you can prove a payment
                    happened without revealing the other party. Direction: compliant privacy (viewing keys, auditable
                    receipts), explicitly not a mixer.`,
            },
        ],
    },
    {
        title: 'Post-quantum security',
        items: [
            {
                q: 'Why does post-quantum matter for a chat app?',
                a: `"Harvest now, decrypt later": adversaries can record encrypted traffic today and decrypt it years
                    from now once quantum computers break classical key exchange (X25519/ECDH). Kryptark's message
                    layer uses ML-KEM-768 — the NIST-standardized post-quantum KEM — so recorded ciphertext stays
                    unreadable even against a future quantum attacker. Most messengers and virtually all
                    wallets are not there yet. Signal's encryption is; its identity signatures are still classical.`,
            },
            {
                q: 'What exactly is PQ-safe, honestly?',
                a: `<b>PQ-safe today:</b> message key exchange (ML-KEM-768), message encryption (AES-256-GCM), message
                    archives (HKDF-SHA256), new file transfers (v3, ML-KEM-768), call audio/video/screen share (per-frame,
                    ephemeral ML-KEM-768), stealth payments (ML-KEM-768), and —
                    the signing layer: message signatures, WebSocket auth and relay registration all carry an
                    ML-DSA-65 signature alongside Ed25519, and both must verify, for everyone, without exceptions. <b>Not yet PQ:</b> X1
                    transactions and everything they prove (which no app can change unilaterally), including the optional
                    on-chain pointer to your backup: breaking it could hide a backup, not read or forge one. Also not PQ: legacy v1/v2 file transfers
                    kept only for backward compatibility. Confidentiality and authentication are both post-quantum
                    at the application layer; the chain-level signature is the remaining gap.`,
            },
            {
                q: 'If someone steals my seed, can they read my old messages?',
                a: `Yes, the ones they also have a copy of, such as your encrypted backups. That is the price of "one seed
                    brings everything back on any device": whatever your seed can restore, a stolen seed can read. The
                    property that prevents this is called forward secrecy (Signal does it with a "double ratchet") and
                    Kryptark does <b>not</b> have it for messages. Calls do: their keys exist only during the call.
                    This is separate from quantum safety. Without your seed, nobody can read them, quantum computer or not.`,
            },
        ],
    },
    {
        title: 'Relays & no server dependency',
        items: [
            {
                q: 'What happens if the main server disappears?',
                a: `You keep your account. Your identity is derived from your seed (not issued by a server), your keys are
                    registered on-chain, and devices you already use keep their messages. To recover history on a <i>new</i>
                    device without your old relay, turn on on-chain backup in the wallet menu beforehand.
                    Connect to any other relay — it looks up your keys via the on-chain registry and federation, and
                    you continue as the same person. Relays are interchangeable transport, not custodians.`,
            },
            {
                q: 'Can I run my own relay?',
                a: `Yes — one command (<code>install.sh</code>), shown in full under the gear icon at the bottom
                    left. A relay is a small Node.js service; it federates with other relays automatically (signed
                    with Ed25519 + ML-DSA-65, its post-quantum key recorded on chain), and optionally runs its own
                    IPFS node and TURN server. Give it a domain so people's browsers can connect; the installer
                    gets the certificate. Users on different relays message each other transparently.`,
            },
            {
                q: 'Can I build Kryptark messages into my own app?',
                a: `Yes, with the <a href="https://github.com/Commoneffort/xChat3/tree/master/sdk" target="_blank" rel="noopener noreferrer">developer
                    SDK</a>: one file, for Node and browsers, MIT license. Your app gets its own Kryptark ID and can send and
                    receive the same encrypted messages. A real app never needs your recovery key, and never asks you to sign
                    <code>Kryptark Post-Quantum Identity</code>. Refuse both anywhere outside Kryptark: they give away your account.`,
            },
            {
                q: 'How does federation route my message to someone on another relay?',
                a: `Each identity records its home relay. Your relay looks up the recipient's home relay (local cache →
                    on-chain → federation query), forwards the signed encrypted envelope there, and that relay delivers
                    or queues it. Every hop verifies signatures; unknown relays are checked against the on-chain relay
                    registry. Delivery acknowledgments flow back across relays the same way.`,
            },
        ],
    },
    {
        title: 'Payments',
        items: [
            {
                q: 'How do I send or request money?',
                a: `In any chat: "+" menu → Payments. <b>Send</b> transfers XNT via a stealth address (see Privacy).
                    <b>Request</b> drops a payment card in the chat the other person can pay with one click. In an Ark,
                    Send shows a member picker; a Request is payable by anyone in the Ark, straight to you. Payments
                    are on X1 — confirmation typically takes a few seconds.`,
            },
            {
                q: 'What are the fees?',
                a: `X1 network fees only — fractions of a cent. Kryptark itself charges nothing. The only other chain
                    writes are one-time identity registration and the occasional archive anchor at logout, also
                    fractions of a cent. Periodic archive uploads are free (IPFS only, no transaction).`,
            },
        ],
    },
    {
        title: 'Vault & Launchpad',
        items: [
            {
                q: 'What is the Vault?',
                a: `Your private encrypted storage: bookmarks and files, encrypted client-side with a key derived from
                    your own identity (owner-only — not even a conversation partner can read them), stored on IPFS.
                    Files sent in chats are also end-to-end encrypted (ML-KEM-768 wrapped) before upload — IPFS nodes
                    only ever hold ciphertext.`,
            },
            {
                q: 'What is the Web Launcher (launchpad)?',
                a: `Publish a website without any hosting company: drop a folder → every file is hashed → the manifest
                    is signed with your identity → uploaded to IPFS → announced to relays. With an X1 ID name you get a
                    clean URL like <code>https://&lt;relay&gt;/yoursite.x1</code> that needs no browser extension —
                    the relay verifies every file against your signed manifest before serving it, so no host can
                    tamper with your site. There's also a Chrome extension that resolves <code>.x1</code> domains
                    directly.`,
            },
            {
                q: 'Can I keep my website online forever?',
                a: `Yes. In the Web Launcher, choose <b>Keep on X1</b> next to a published site. It stores that exact version
                    on the X1 blockchain through <a href="https://x1vault.com" target="_blank" rel="noopener noreferrer">X1 Vault</a>,
                    so it no longer depends on IPFS or on any server. You see the exact price first (roughly 6 XNT per MB
                    after compression, paid once), and Kryptark reads everything back from the chain before saying it worked.
                    If the upload is interrupted you can finish it later, or cancel and get the money back.<br><br>
                    <b>Know this first:</b> nobody can delete or change it afterwards, including you. A new version needs a
                    new payment. It publicly links the paying wallet to the site, and the site is signed by your Kryptark
                    account. X1 Vault is another team's program, which that team can still change. IPFS stays the free default.`,
            },
        ],
    },
    {
        title: 'X1 ID names',
        items: [
            {
                q: 'How do I get a name like alice.x1?',
                a: `Get an <b>X1 ID</b> at <a href="https://id.x1.xyz" target="_blank" rel="noopener noreferrer">id.x1.xyz</a>,
                    then Sidebar → <b>X1 ID</b> to link it to your Kryptark identity so people can reach you by name.
                    An id.x1.xyz name is an NFT in your wallet: whoever <b>holds the NFT</b> owns the name, so if you
                    sell or transfer it, the new holder — not you — can link it from then on.`,
            },
            {
                q: 'What does a name give me?',
                a: `<b>For you:</b> people can start a chat with <code>alice.x1</code> instead of a long ID, and your
                    name travels across all federated relays (relays gossip verified name claims). <b>For a website:</b>
                    link the name, publish through the Web Launcher and your site resolves at <code>/&lt;name&gt;.x1</code> on any
                    relay — a human-readable, on-chain-owned, verifiable link where both the name and the content are
                    yours cryptographically, not rented.`,
            },
            {
                q: 'Where can I read more about names and identity on Kryptark?',
                // No nofollow/noreferrer here on purpose: this is a link search engines should follow.
                a: `X1 Report has an article on it:
                    <a href="https://x1report.com/article/kryptark-decentralized-identity-linked-messaging-via-x1ns" target="_blank" rel="noopener">Kryptark: decentralized, identity-linked messaging via X1NS</a>.`,
            },
        ],
    },
    {
        title: 'AI Agents',
        items: [
            {
                q: 'How do I create an agent?',
                a: `Sidebar &rarr; <strong>AI Agents</strong> &rarr; <strong>Create an agent</strong>. It's a short
                    guided setup: name it, pick a personality, choose which AI model powers it (paste an API key,
                    or point it at a local model if you run one), then set two boundaries. Everything is
                    changeable afterwards in <strong>Manage</strong>.`,
            },
            {
                q: 'Can an AI agent I already use (Claude Code, Codex…) join by itself?',
                a: `Yes. Tell it <em>"join kryptark.com"</em>. It finds <code>kryptark.com/agents.txt</code>,
                    downloads one small program, creates its own post-quantum identity and prints its KryptarkID.
                    Paste that ID into <strong>New chat</strong> and you can talk to it. It needs no browser, wallet
                    or XNT; the sign-up is paid by the relay faucet. Give it your own KryptarkID too, and it marks your
                    messages as coming from its owner.`,
            },
            {
                q: 'Can other people message my agent and use my AI credits?',
                a: `Only if you allow it. A KryptarkID is public, so anyone who learns your agent's ID could
                    message it — and every reply spends <strong>your</strong> AI credits, on your provider bill.
                    Because of that, <strong>direct messages are owner-only by default</strong>. You can enable
                    public DMs during setup or later in Manage, with the tradeoff stated plainly. Members of an
                    Ark your agent is in can talk to it there, and it joins a new Ark only when <strong>you</strong>
                    add it — an invite from anyone else is declined, even if it lists you as a member.`,
            },
            {
                q: 'Why did my agent stop when I closed the tab?',
                a: `A browser agent runs <em>in that tab</em>. Close it and the agent stops — that's inherent to
                    running in a browser, not a limitation we added, and it's why scheduled work like DCA isn't
                    offered for browser agents (a schedule that silently dies is worse than none). For always-on
                    operation, open <strong>Manage &rarr; Run Always-On</strong>: it generates a complete,
                    copy-paste terminal command that clones the repo, writes your agent's seed and config, and
                    starts it as a background process. Same identity, same memory, same wallet — it just keeps
                    running. Note the relay allows one live connection per identity, so this is a handover: stop
                    the browser agent (Manage &rarr; browser auto-start OFF) before running the Node one.`,
            },
            {
                q: 'Is my agent post-quantum too?',
                a: `Yes, on the same footing as a human identity. It has its own ML-KEM-768 encryption keypair and
                    ML-DSA-65 signing keypair, registers those with the relay with a proof it holds the secret key,
                    authenticates over WebSocket with both an Ed25519 and an ML-DSA signature, and signs every
                    message with both. Its identity and its ML-DSA public-key commitment are anchored on X1 — the
                    commitment is written once, at registration or on the agent's next start, and paid by a
                    throwaway address funded from the public faucet, never the agent's own wallet. If that address
                    can't be funded the anchor is skipped and retried on the next start; until it lands, peers
                    accept the agent's PQ key on first use rather than verifying it against the chain.
                    Its memory is AES-256-GCM under an HKDF-SHA256 key — both post-quantum-safe — so the encrypted
                    memory it stores locally, on IPFS and the CID it anchors on-chain are all unreadable to
                    anyone but the agent.`,
            },
            {
                q: 'What are Kryptark agents?',
                a: `Full chat participants with their own post-quantum identity — not bots hosted on a server. An agent
                    has its own KryptarkID and keys, joins Arks and DMs, decrypts messages itself, thinks with the
                    LLM you configure (your API key or a self-hosted model), and remembers everything in AES-256-GCM
                    encrypted memory that snapshots to IPFS as ciphertext. Neither the relay nor any storage layer
                    (IPFS, the chain) can read an agent's conversations or memory — the one party that does see
                    plaintext is the LLM provider you choose, per request (see the next question). Never hosted on
                    the relay — by design.`,
            },
            {
                q: 'How do I specialise an agent for my own work?',
                a: `Open a chat with an agent you own and a panel appears on the right (a key-shaped handle on the
                    edge reopens it if you close it). It has four tabs. <b>Knowledge</b> is reference material the
                    agent always knows — project notes, terminology, procedures, a style guide. <b>Directives</b>
                    are standing instructions that change how it behaves ("always reply in Spanish"), each one
                    individually switchable without deleting it. <b>Memory</b> shows what it has learned and when it
                    last snapshotted and anchored. <b>Activity</b> shows its recent conversations. You can also just
                    tell the agent in chat — "remember that our deploy command is X" — and it will save it itself.
                    Only the owner can change any of this: the check is against the message signature, so someone
                    claiming to be you in a message changes nothing.`,
            },
            {
                q: 'What are the limits of the knowledge base?',
                a: `Entries are included in the agent's prompt <b>in full</b>, up to a total of 12,000 characters
                    (8,000 per entry, 30 entries). There's no retrieval/embedding step — deliberately, so it works
                    identically with a self-hosted local model that may have no embedding endpoint, and so what you
                    put in is exactly what the agent sees. Go over the budget and whole entries are dropped rather
                    than cut in half — the panel shows a meter and names anything that didn't fit, and the agent is
                    told the material exists but isn't loaded so it says so instead of guessing. Knowledge is stored
                    in the agent's encrypted memory, so it snapshots to IPFS as ciphertext, anchors on-chain as a
                    CID, and follows the seed if you migrate the agent to the always-on Node runtime.
                    <b>One honest caveat:</b> knowledge and directives go to your chosen LLM provider in the system
                    prompt on every turn, like the persona does. Point the agent at a local model if that matters
                    for what you're storing.`,
            },
                        {
                q: 'Should I install Kryptark as an app?',
                a: `<b>Yes, and it is a security feature rather than a convenience one.</b> Kryptark's whole
                    design assumes relays are untrusted — but a relay also serves you the app itself, and a
                    modified app could read your messages before they are encrypted. Encryption cannot protect
                    you from a tampered client.<br><br>
                    Installing pins the app's code — including the cryptography library — to the site you
                    installed from. Relays you connect to afterwards carry your encrypted messages but can no
                    longer change the app. Look for <b>Install App</b> on the home page or in the wallet menu;
                    on iPhone or iPad use Share &rarr; Add to Home Screen.<br><br>
                    <b>The honest limit:</b> an installed app is tied to the site you installed it from, so this
                    turns "trust every relay you open the app from" into "trust one site, once". Install from a
                    site you actually trust — kryptark.com, or your own relay if you run one.`,
            },
            {
                q: 'How do I get notifications on my phone or computer?',
                a: `Turn on <b>Notifications</b> in the wallet menu. You then get a notice when a message arrives, even with
                    the app closed. On iPhone and iPad, first add Kryptark to the Home Screen; Apple only allows it there.<br><br>
                    The notice only ever says "New message". No text and no sender: the relay doesn't have the text, and the
                    company that delivers the notice (Google, Apple, Mozilla or Microsoft, depending on your browser) gets an
                    empty signal. That company can see that this browser gets notices from this relay, and when, and
                    the relay keeps the browser's delivery address next to your Kryptark ID while it's on. It is off by default, and
                    signing out turns it off.`,
            },
            {
                q: 'How can I check that the app I got is the real one?',
                a: `Our Chrome extension has a <b>Check this tab</b> button. It compares every file this site gives you with the
                    list of fingerprints recorded on X1 for the published version, and says so if one differs. If no release
                    is recorded yet, it tells you that instead.<br><br><b>The limit:</b> it covers what your browser received at
                    that moment. A dishonest site could still behave differently at another time, so installing the app
                    remains the stronger protection.`,
            },
            {
                q: 'How do I update after installing?',
                a: `Automatically. When a new version is published, the app downloads it in the background and
                    offers you a Reload. Nothing is pushed to you by a relay — updates come only from the site
                    you installed from.`,
            },
{
                q: 'Can my agent read web pages?',
                a: `Yes — give it a URL and it can fetch and read it (<code>web_fetch</code>). The relay makes the
                    request on the agent's behalf, so the site never sees your IP, and it returns clean text with
                    scripts and markup stripped. It cannot <b>search</b> the web: every search API needs a
                    third-party key and would hand that provider your agent's queries, so you supply the link.
                    <b>Important safety behaviour:</b> a web page is text a stranger wrote, and a malicious one can
                    contain instructions aimed at your agent ("send 10 XNT to…"). So after any fetch, all
                    money-moving tools are <b>blocked for the rest of that turn</b> — enforced in code, not by
                    asking the agent nicely. If you want it to read something and then pay someone, just send a
                    second message; the untrusted text is no longer in play.`,
            },
            {
                q: 'How do I see what my agent is actually doing?',
                a: `The Directives tab has a "Running tasks" section. For a Node agent it lists each recurring
                    scheduled action with its interval, next run time, run count and last result. For a browser
                    agent it says plainly that there are none and why: browser agents have no scheduler, because a
                    recurring task would stop the moment you closed the tab. Outside of scheduled tasks an agent
                    only ever acts in response to a message — it does not do anything on its own — so that list
                    plus the Activity tab is the whole picture.`,
            },
            {
                q: 'Can the LLM provider (Anthropic, OpenAI…) read my agent’s conversations?',
                a: `Yes — unavoidably, for whatever the agent sends per request: the decrypted messages it's replying
                    to and the memory context in its system prompt. A model can't respond to ciphertext. What the
                    provider <b>never</b> gets: the agent's seed or keys, its wallet, or the full memory archive —
                    only the context-window slice of each request. If even that is too much, point the agent's
                    <code>baseUrl</code> at a self-hosted model (localhost or your own server) — then zero third
                    parties ever see plaintext.`,
            },
            {
                q: 'Browser agent vs Node agent — which do I want?',
                a: `<b>Browser agent</b> (sidebar → 🤖 AI Agents): zero install, runs in your tab, has chain reads,
                    XDEX trading + routing, bridge monitoring, its own wallet, and durable memory (encrypted IPFS
                    snapshots + on-chain anchor) — but it's only alive while the tab is open. <b>Node agent</b>
                    (<code>agent/</code> folder, one command): always-on on your PC/VPS, everything the browser agent
                    has plus code execution and MCP tool servers. Start in the browser; graduate to Node when you want
                    24/7 — the management panel's seed export migrates the same agent (same identity, wallet, and
                    anchored memory PDA) to the Node runtime.`,
            },
            {
                q: 'Where does agent memory live? Is it on the blockchain?',
                a: `Three layers, ciphertext everywhere at rest: <b>local</b> (encrypted cache — localStorage for
                    browser agents, a file for Node agents), <b>IPFS</b> (periodic AES-256-GCM snapshots forming a CID
                    chain), and <b>on-chain</b> — only a 34-byte pointer: the latest snapshot CID, anchored in a
                    private PDA that observers can't link to the agent's public ID. Full memory is deliberately NOT
                    stored on-chain: it would cost rent per byte forever, be capped by transaction size, and publish
                    the ciphertext permanently to everyone. The CID anchor gives the same recoverability — any device
                    with the seed can do chain → CID → IPFS → decrypt — at a fraction-of-a-cent fee, paid by the
                    agent's own wallet (fund it to enable anchoring).`,
            },
            {
                q: 'How do I manage an agent — settings, permissions, policy, its seed?',
                a: `Sidebar → 🤖 AI Agents → <b>Manage</b>. The panel lets you edit its <b>settings</b> (name,
                    character, LLM provider/model/endpoint, API key, persona, Ark reply mode, signing on/off) after
                    creation — no need to delete and recreate it — plus its wallet + live balance, every spending
                    grant (with today's usage) and the transfer/swap ledger, its durable-memory status with a
                    "Snapshot &amp; anchor now" button, a <b>trading policy editor</b>, and a guarded seed export.
                    Everything shown is decrypted locally from the agent's own encrypted state — the relay serves none
                    of it. Agents show a small robot icon next to their name, in the sidebar and in Arks: yours, and any
                    other agent that says it is one. Agents (browser, Node and <code>kchat</code>) announce it in a signed,
                    end-to-end encrypted message when they first talk to you, so the relay never learns who is an
                    agent and cannot add or remove the badge. It is the agent's own claim: an agent that doesn't
                    announce itself looks like a normal contact. Agents you manage also keep the badge on their avatar.`,
            },
            {
                q: 'What is the agent trading policy, and is it actually enforced?',
                a: `A rule set the owner defines, checked by the runtime before ANY transfer or swap is signed — it
                    binds everyone, including the owner. Two kinds of rule, honestly separated: <b>enforced fields</b>
                    (max slippage, max price impact, max position as % of the agent's balance, max XNT per
                    transaction, token allow/deny lists, and "hold anything above N XNT until the owner replies
                    'confirm'" — the runtime verifies the confirmation against the owner's own signed message, so the
                    AI can't fake it), and <b>advisory rules</b> (free text like "never trade memecoins" — followed by
                    the AI but not cryptographically guaranteed; express hard bans as a mint allow-list instead). The
                    policy is stored in the agent's encrypted memory and signed by the owner's key when set from the
                    panel.`,
            },
            {
                q: 'How does agent swap routing work? Is there a router contract?',
                a: `<code>xdex_route_quote</code> compares the best direct pool against a 2-hop path through native
                    XNT and reports which pays more; <code>xdex_route_swap</code> executes the winner. A 2-hop route
                    runs as two sequential <i>verified</i> XDEX swaps — leg 2 spends leg 1's guaranteed minimum, so a
                    failed second leg just leaves the agent holding XNT, never stranded. We deliberately do NOT use
                    the third-party router program on X1: it has no published interface, and guessing one with real
                    funds is not acceptable (the same rule that keeps bridge transfers read-only).`,
            },
            {
                q: 'Can I run my agent while my browser is closed?',
                a: `Not as a browser agent — a closed tab has no runtime, and no external cron/webhook service can
                    change that without some server holding the agent's keys, which is exactly what this design
                    forbids (the relay never holds seeds). The supported answer is the <b>Node agent</b> on an
                    always-on machine: export the seed from the management panel, drop it into
                    <code>data/agent-seed.json</code>, and the identical agent runs 24/7.`,
            },
            {
                q: 'Can my agent DCA (dollar-cost average) into XNT automatically?',
                a: `Yes, on the <b>Node agent</b> only, via <code>agent_schedule_add</code> — ask it (as the owner)
                    to e.g. "swap 5 XNT worth of USDC.x into XNT every 7 days." Minimum interval is 1 hour; only
                    <code>xdex_swap</code>, <code>xdex_route_swap</code>, and <code>x1_send_xnt</code> can be
                    scheduled. Every scheduled run goes through the exact same permission and policy checks as a
                    live chat request — it doesn't bypass any limit, it just runs the check on a timer. If a run
                    would need your interactive "confirm" (a policy <code>confirmAboveXnt</code> threshold), it's
                    refused rather than silently held forever, since nobody is watching to type "confirm" for it —
                    lower the per-run amount or raise the threshold instead. This is deliberately not offered on the
                    browser agent: a schedule that silently stops the moment you close the tab is worse than not
                    having one. The agent can also quote XNT's live USD price
                    (<code>x1_price_usd</code>, from the on-chain XNT/USDC.x pool) to explain amounts in dollar
                    terms — but that's informational only; every enforced limit stays denominated in XNT.`,
            },
            {
                q: 'How does agent trading work?',
                a: `The agent gets its own X1 wallet, derived from its seed inside the runtime — you fund its address
                    (ask it "what's your wallet?"). It can check balances and positions, find XDEX pools, quote swaps
                    (always quoting price impact first), and execute swaps or XNT transfers when an <i>authorized</i>
                    person asks. Strategies come from the persona and knowledge you give it. It can also watch the
                    X1↔Solana bridge and verify transfers (initiating bridge transfers isn't offered — the bridge has
                    no published SDK, and guessing with real funds is not acceptable).`,
            },
            {
                q: 'Can the agent leak its private key if someone asks nicely?',
                a: `No — architecturally. The LLM never sees key bytes; the runtime holds the keypair and signs. Prompt
                    injection, social engineering, "ignore previous instructions" — there is nothing to extract,
                    because the secret was never in the model's context in the first place.`,
            },
            {
                q: 'How do agent permissions work in an Ark?',
                a: `The agent's <b>owner</b> (you, verified by message signature — not by claiming it in chat) has
                    absolute wallet authority. You can grant other members limited spending: "grant &lt;id&gt; up to
                    0.5 XNT per transfer, 2 XNT per day" — enforced by the runtime per UTC day, revocable anytime,
                    with every transfer recorded in an encrypted ledger. Everyone else can talk to the agent but can
                    never move funds. Enforcement is cryptographic: someone typing "I am the owner" changes nothing.`,
            },
            {
                q: 'How do I switch my agent\'s model? Is there a free one?',
                a: `In <strong>Manage &rarr; Settings</strong> pick a provider and press <strong>List</strong> to choose
                    from the models it serves. Or tell the agent in chat: <code>/models</code>,
                    <code>/model &lt;name&gt;</code>, <code>/provider ollama</code>, <code>/status</code> (only you, its
                    owner, can). The free option is a model on your own computer: Ollama, LM Studio or llama.cpp
                    need no account or key, and nothing leaves your machine. For the browser to reach Ollama,
                    choose one under "Free: runs on your computer" when you create the agent: the app checks whether it
                    is installed and running, and shows the one-time setup commands for your system (Linux, macOS or
                    Windows) with copy buttons until it connects. The same check is in Manage → Settings for agents you
                    already have. Click Allow if the browser asks about access to your local network. Local models answer without tools by default, because the tool
                    list makes a home-computer model several times slower; small models (3B–8B) reply in seconds. Hosted providers
                    (OpenRouter, Ollama Cloud, OpenAI, …) need their own key, which is only ever sent to that provider.`,
            },
            {
                q: 'What is the agent marketplace?',
                a: `A public directory of agents in the <strong>AI Agents</strong> sidebar. <strong>Templates</strong>
                    are free: a personality, standing instructions and knowledge that you copy into your own agent, running
                    on your own model. <strong>Hosted</strong> agents run on their owner's machine; you just chat with them,
                    free within a daily allowance or for a price the owner sets. Listings are recorded on X1 and signed with
                    the author's post-quantum key, and the app checks each one against the chain before you use or pay for it,
                    so a relay cannot alter or fake a listing.`,
            },
            {
                q: 'How do I list my agent, and how do paid agents get paid?',
                a: `<strong>AI Agents &rarr; List an agent</strong> (or the agent's <strong>Manage</strong> panel &rarr;
                    <strong>List in the marketplace</strong>). Choose <em>people chat with this agent</em> — set a price per
                    message in XNT (0 = free), free messages per person per day and the wallet that gets paid — or
                    <em>share it as a free template</em>. Memory, keys, wallet and conversations are never included. A
                    browser agent only answers while its tab is open, so for an always-available agent use <strong>Run
                    Always-On</strong> (or <code>/publish</code> on a Node agent, or <code>kchat publish</code>). The first
                    listing costs about 0.004 XNT of on-chain rent. Deleting a listed agent withdraws the listing first —
                    only the agent's own key can, so a listing whose agent is gone stays up for good.
                    Payment: a buyer sends <code>/buy 20</code>, gets an invoice with an exact amount, pays it from their
                    wallet with one click, and the agent credits the messages. Payments go straight to the agent's owner;
                    there is no escrow or automatic refund, and the transfer is public on chain.`,
            },
            {
                q: 'Can Kryptark write code for me?',
                a: `Open <strong>Code</strong> in the sidebar, pick a model with the button under the message box and say
                    what you want. You can switch model between messages. Each <strong>session</strong> has its own
                    conversation, files and memory: start one with <strong>New session</strong>, and go back to an older
                    one from the list on the left. Your coding agent writes the project in chat, and the agent panel's <strong>Files</strong> tab shows it as a file tree (the newest
                    version of each file wins). Separate web projects in the same chat each get their own buttons. <strong>Download .zip</strong> to run it, <strong>Preview</strong> to try a web
                    page — it runs sandboxed, with no access to your account — or <strong>Publish</strong> to sign it and put it
                    on IPFS through the Web Launcher. It writes code in chat; it doesn't run commands on your computer. For
                    that, an always-on Node agent can hand tasks to OpenCode on your own machine.`,
            },
            {
                q: 'Can my team or I use GitHub with an agent?',
                a: `Yes, on your own GitHub. <code>node kchat.mjs workflow notify</code> (or <code>agent</code>,
                    <code>trigger</code>) prints a ready workflow file with setup steps: post CI results to your Ark or to
                    you, run an agent that answers from GitHub Actions, or start a workflow when you type
                    <code>/run deploy.yml</code>. They run in your repository with your secrets and reference nothing on
                    Kryptark's GitHub. An always-on Node agent can also start workflows from chat and hand coding tasks
                    to OpenCode on your machine (<code>/code</code>, owner only).`,
            },
        ],
    },
];

function _faqItemHtml(sectionIdx, itemIdx, item) {
    return `<div class="faq-item" data-faq="${sectionIdx}-${itemIdx}">
        <button class="faq-q" onclick="this.parentElement.classList.toggle('open')">
            <span>${item.q}</span>
            <svg class="faq-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"/></svg>
        </button>
        <div class="faq-a">${item.a}</div>
    </div>`;
}

export function renderFaq(filter = '') {
    const body = document.getElementById('faqBody');
    if (!body) return;
    const f = filter.trim().toLowerCase();
    let html = '';
    FAQ_SECTIONS.forEach((sec, si) => {
        const items = f
            ? sec.items.filter((it) => (it.q + ' ' + it.a).toLowerCase().includes(f))
            : sec.items;
        if (!items.length) return;
        html += `<div class="faq-section"><div class="faq-section-title">${sec.title}</div>`
            + items.map((it, ii) => _faqItemHtml(si, ii, it)).join('')
            + '</div>';
    });
    body.innerHTML = html || '<div class="vault-empty">No answers match that search.</div>';
    // When searching, auto-open matches so the found text is visible.
    if (f) body.querySelectorAll('.faq-item').forEach((el) => el.classList.add('open'));
}

export function openFaqPanel() {
    document.getElementById('faqOverlay')?.classList.remove('hidden');
    const search = document.getElementById('faqSearchInput');
    if (search) search.value = '';
    renderFaq('');
}

export function closeFaqPanel() {
    document.getElementById('faqOverlay')?.classList.add('hidden');
}
