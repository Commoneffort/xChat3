// Model menu + Code screen: every provider lists its models, a key typed for one provider is
// never sent to another, and code blocks survive inline formatting.
import fs from 'node:fs';
import { AGENT_PROVIDERS } from '../webapp/public/xchat-browser-agent.js';
let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? '  ✓ ' : '  ✗ ') + m); };
const src = fs.readFileSync(new URL('../webapp/public/xchat.js', import.meta.url), 'utf8');
const html = fs.readFileSync(new URL('../webapp/public/index.html', import.meta.url), 'utf8');

console.log('\n[1] catalog');
for (const [k, p] of Object.entries(AGENT_PROVIDERS)) {
    if (p.keyless || k === 'openrouter') continue;
    ok(Array.isArray(p.models) && p.models.length >= 2 && p.models.includes(p.model), `${k}: ${p.models?.length} models, default ${p.model} listed`);
}
const stale = ['gpt-4o-mini', 'grok-2-latest', 'glm-4-plus', 'moonshot-v1-8k', 'gemini-2.0-flash', 'qwen-plus'];
ok(!Object.values(AGENT_PROVIDERS).some((p) => stale.includes(p.model)), 'no retired default models');
const node = fs.readFileSync(new URL('./agent-llm.js', import.meta.url), 'utf8');
ok(!stale.some((m) => node.includes(`'${m}'`)), 'Node runtime defaults updated too');

console.log('\n[2] key isolation');
const lift = (sig) => { const i = src.indexOf(sig); let d = 0, j = src.indexOf('{', src.indexOf(')', i)); for (let k = j; k < src.length; k++) { if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1); } };
const follow = new Function(lift('function _keyFollowsProvider(') + '; return _keyFollowsProvider;')();
const el = { value: '', dataset: {} };
follow(el, 'openai'); el.value = 'sk-openai';
follow(el, 'openai'); ok(el.value === 'sk-openai', 'same provider keeps the key');
follow(el, 'grok');   ok(el.value === '', 'switching provider clears the key');
for (const fn of ['window.codeProviderChange = function', 'window.agentWizardProviderChange = function', 'window.agentMgListModels = async function'])
    ok(lift(fn).includes('_keyFollowsProvider('), `${fn.split(' ')[0]} applies it`);

console.log('\n[3] UI wiring');
for (const id of ['navCode', 'codeBar', 'codePop', 'codeSessions', 'codeModelMenu', 'wizModelMenu', 'codeProvider', 'agentsView', 'agentsPanel']) ok(html.includes(`id="${id}"`), `#${id} present`);
for (const id of ['codeOverlay', 'agentsModal']) ok(!html.includes(`id="${id}"`), `the ${id} window is gone`);
const allowed = new Function(src.slice(src.indexOf('const SIGNED_OUT_ALLOWED ='), src.indexOf(';', src.indexOf('const SIGNED_OUT_ALLOWED ='))) + '; return SIGNED_OUT_ALLOWED;')();
for (const fn of ['openCodeWorkspace()', 'codeTogglePicker()', 'openAgentsView()', "marketSetKind('hosted')"]) ok(allowed.test('window.' + fn), `signed out: ${fn} is open`);
for (const fn of ['agentsMine()', 'agentWizardOpen()', 'marketListYours()', "marketUse('x')", 'codeAgentSettings()', "codeDeleteSession('x')"]) ok(!allowed.test('window.' + fn), `signed out: ${fn} asks for sign-in`);
ok(lift('async function _codePrepareSend(').includes('allowSigning: false, allowPublicDms: false'), 'the coding agent starts with the wallet off and owner-only');

console.log('\n[4] code blocks');
const esc = lift('function escapeHtml(');
const md = new Function('URL_REGEX_G', 'safeUrl', esc + lift('function linkifyHtml(') + lift('function renderMarkdown(') + ';return renderMarkdown;')(/https?:\/\/[^\s<]+/g, (x) => x);
const out = md('```py\nx = 2 ** 3  # *not italic*\n<script>\n```');
ok(out.includes('2 ** 3') && out.includes('*not italic*'), 'formatting characters inside code are kept');
ok(out.includes('&lt;script&gt;') && !out.includes('<script>'), 'code is escaped');
ok(out.includes('copyCodeBlock') && out.includes('data-lang="py"'), 'Copy/Save bar with language');
ok(!md('a \u0000CB3\u0000 b').includes('undefined'), 'a forged placeholder renders nothing');
ok(lift('window.saveCodeBlock = function').includes("'application/octet-stream'"), 'Save downloads bytes, never renders them');
console.log('\n[5] project files from agent replies');
const env = 'const state = { messages: new Map() }; const _shownMessages = (a) => state.messages.get(a) || [];\n' + src.match(/const _FILE_PATH = [^\n]+/)[0] + '\n' + lift('function _cleanFilePath(') + lift('function _projectFiles(')
    + "\nconst _CRC_TABLE = " + src.match(/const _CRC_TABLE = ([^\n]+)/)[1] + '\n' + lift('function _crc32(') + lift('function _zipFiles(') + '; return { state, _projectFiles, _cleanFilePath, _zipFiles, _crc32 };';
const F = new Function(env)();
const B = '```';
F.state.messages.set('A', [
    { direction: 'received', content: `Here:\n\n\`src/app.py\`\n${B}python\nprint(1)\n${B}\n\n**README.md**\n${B}md\n# hi\n${B}` },
    { direction: 'sent', content: `\`evil.sh\`\n${B}sh\nrm -rf /\n${B}` },
    { direction: 'received', content: `Fixed:\n\`src/app.py\`:\n${B}python\nprint(2)\n${B}\n\`../../etc/passwd\`\n${B}\nx\n${B}\n\`/abs/x.js\`\n${B}js\n1\n${B}\n${B}js\n// file: lib/util.js\nexport const a = 1;\n${B}` },
]);
const files = F._projectFiles('A');
ok([...files.keys()].sort().join() === 'README.md,lib/util.js,src/app.py', 'paths found (backticks, bold, in-block comment): ' + [...files.keys()].sort().join(' '));
ok(files.get('src/app.py').code === 'print(2)', 'the newest version of a file wins');
ok(!files.has('evil.sh'), 'only the agent\'s replies count, not what was sent to it');
ok(![...files.keys()].some((k) => k.includes('..') || k.startsWith('/')), '".." and absolute paths are refused');
for (const bad of ['../x.js', 'a/../b.js', '/etc/x.conf', 'C:\\x.js', 'a//b.js', 'x.js; rm -rf', '<img src=x>.js']) ok(F._cleanFilePath(bad) === null, `refused: ${bad}`);
ok(F._crc32(new TextEncoder().encode('123456789')) === 0xCBF43926, 'CRC-32 matches the standard check value');
const zipBlob = F._zipFiles([['p/a.txt', 'hello\n'], ['p/b/c.py', 'print(1)\n']]);
const bytes = new Uint8Array(await zipBlob.arrayBuffer());
fs.writeFileSync(new URL('../.tmp-test.zip', import.meta.url), bytes);
const { execFileSync } = await import('node:child_process');
// Python's zipfile checks CRCs and the central directory, so it is a fair independent reader.
const py = "import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); assert z.testzip() is None; print(','.join(z.namelist())); print(z.read('p/b/c.py').decode(), end='')";
let listing = '', content = '';
try { const out = execFileSync('python3', ['-I', '-c', py, new URL('../.tmp-test.zip', import.meta.url).pathname]).toString(); [listing, ...content] = out.split('\n'); content = content.join('\n'); } catch (e) { listing = 'ERR ' + e.message; }
fs.unlinkSync(new URL('../.tmp-test.zip', import.meta.url));
ok(listing === 'p/a.txt,p/b/c.py' && content === 'print(1)\n', 'the .zip passes an independent reader (CRC + directory) with the right files');

console.log('\n[6] preview + publish');
const P = new Function(lift('function _resolveRel(') + lift('function _buildPreviewDoc(') + lift('function _projectEntryHtml(') + lift('function _splitProjects(') + '; return { _splitProjects, _resolveRel, _buildPreviewDoc, _projectEntryHtml };')();
const pf = new Map([
    ['site/index.html', { code: '<link rel="stylesheet" href="css/app.css"><script src="./js/app.js"></script><script src="https://cdn.x/y.js"></script><link rel="icon" href="x.ico">' }],
    ['site/css/app.css', { code: 'body{color:red}</style><script>alert(1)</script>' }],
    ['site/js/app.js', { code: 'console.log("</script><b>")' }],
]);
const doc = P._buildPreviewDoc(pf, P._projectEntryHtml(pf));
ok(doc.includes('body{color:red}') && doc.includes('console.log('), 'local CSS and JS are inlined');
ok(!/<\/style><script>alert/.test(doc) && !doc.includes('"</script><b>'), 'a file cannot break out of its inlined tag');
ok(doc.includes('src="https://cdn.x/y.js"') && doc.includes('rel="icon"'), 'external scripts and non-stylesheet links are left alone');
ok(P._resolveRel('a/b/index.html', '../c.js') === 'a/c.js' && P._resolveRel('index.html', 'https://x/y') === null, 'relative paths resolve; absolute URLs are not looked up');
const pvFn = lift('window.apPreviewProject = function');
ok(/sandbox="allow-scripts allow-forms allow-modals"/.test(pvFn) && !pvFn.includes('allow-same-origin') && !pvFn.includes('allow-top-navigation') && !pvFn.includes('allow-popups'), 'preview iframe: scripts only, opaque origin, no top navigation or popups');
const pub = lift('window.apPublishProject = function');
ok(pub.includes('wlState.files.set(') && pub.includes('openWebLauncherPanel'), 'Publish hands the files to the Web Launcher (signing + IPFS + announce unchanged)');

console.log('\n[7] several projects in one chat');
const split = (o) => P._splitProjects(new Map(Object.entries(o).map(([p, code]) => [p, { code }]))).map((p) => `${p.dir}|${p.entry}|${[...p.files.keys()].sort()}`).join(' ; ');
const eq = (o, want, msg) => { const got = split(o); ok(got === want, got === want ? msg : `${msg}: got ${got}`); };
eq({ 'index.html': '<h1>quiz</h1>', 'quiz.py': '', 'guess/index.html': '<h1>guess</h1>' }, '|index.html|index.html,quiz.py ; guess|guess/index.html|guess/index.html', 'a second game in its own folder is its own project');
eq({ 'index.html': '', 'make_zip.py': 'open("guess/index.html")', 'guess/index.html': '<script src="js/a.js">', 'guess/js/a.js': '' }, '|index.html|index.html,make_zip.py ; guess|guess/index.html|guess/index.html,guess/js/a.js', 'a script naming the folder does not merge them; the game keeps its subfolders');
eq({ 'index.html': '<a href="about/">', 'about/index.html': '' }, '|index.html|about/index.html,index.html', 'a page the site links to stays with the site');
eq({ 'index.html': '', 'app.css': '', 'about/index.html': '<link href="../app.css">' }, '|index.html|about/index.html,app.css,index.html', 'a page using the site\'s CSS stays with the site');
eq({ 'app.py': '', 'templates/index.html': '' }, '|templates/index.html|app.py,templates/index.html', 'the only HTML folder is not split from its backend');
eq({ 'a/index.html': '', 'b/index.html': '<a href="../a/index.html">', 'README.md': '' }, '|null|README.md ; a|a/index.html|a/index.html ; b|b/index.html|b/index.html', 'two sibling games split; leftovers stay downloadable');
eq({ 'Coder/index.html': '', 'Coder/guess/index.html': '' }, '|Coder/index.html|Coder/index.html ; Coder/guess|Coder/guess/index.html|Coder/guess/index.html', 'works under an Ark agent\'s folder');

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
