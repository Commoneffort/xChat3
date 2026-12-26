#!/usr/bin/env python3
"""
Kryptark — Technical White Paper PDF Generator
Uses ReportLab to produce a polished, multi-section PDF.

Describes the CURRENT state of the protocol and where it is going. It deliberately
carries no version history and no audit narrative: a white paper should tell a reader
what the system is today and what is planned, not how it got here.
"""

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import cm
from reportlab.lib.colors import HexColor, white, black
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.platypus import Flowable
import datetime
import textwrap

# ── Colour Palette ────────────────────────────────────────────────────────────

PURPLE       = HexColor('#7c3aed')
PURPLE_LIGHT = HexColor('#a78bfa')
PURPLE_DIM   = HexColor('#2d1b69')
BG_DARK      = HexColor('#0d0d0d')
BG_MID       = HexColor('#131318')
GREY_LIGHT   = HexColor('#1f2937')
GREY_MID     = HexColor('#374151')
GREY_DARK    = HexColor('#9ca3af')
TBL_LIGHT    = HexColor('#e5e7eb')
TBL_MID      = HexColor('#9ca3af')
GREEN        = HexColor('#22c55e')
RED          = HexColor('#ef4444')
AMBER        = HexColor('#f59e0b')
CODE_BG      = HexColor('#1e1b2e')
CODE_FG      = HexColor('#c4b5fd')
WHITE        = white

# ── Page Setup ────────────────────────────────────────────────────────────────

PAGE_W, PAGE_H = A4
MARGIN = 2.0 * cm
DOC_W  = PAGE_W - 2 * MARGIN

# Relative to this file, so it works for any checkout and leaks no host layout.
import os
OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'whitepaper.pdf')

# ── Styles ────────────────────────────────────────────────────────────────────

def build_styles():
    base = getSampleStyleSheet()

    def S(name, parent='Normal', **kw):
        return ParagraphStyle(name, parent=base[parent], **kw)

    return {
        'cover_title': S('cover_title',
            fontSize=36, leading=44, textColor=PURPLE,
            fontName='Helvetica-Bold', alignment=TA_CENTER, spaceAfter=6),
        'cover_sub': S('cover_sub',
            fontSize=16, leading=22, textColor=PURPLE_LIGHT,
            fontName='Helvetica', alignment=TA_CENTER, spaceAfter=4),
        'cover_tagline': S('cover_tagline',
            fontSize=11, leading=16, textColor=GREY_MID,
            fontName='Helvetica', alignment=TA_CENTER, spaceAfter=2),
        'cover_meta': S('cover_meta',
            fontSize=9, leading=13, textColor=GREY_MID,
            fontName='Helvetica', alignment=TA_CENTER),
        'h1': S('h1', fontSize=22, leading=28, textColor=PURPLE,
                fontName='Helvetica-Bold', spaceBefore=20, spaceAfter=8),
        'h2': S('h2', fontSize=15, leading=20, textColor=PURPLE_LIGHT,
                fontName='Helvetica-Bold', spaceBefore=14, spaceAfter=6),
        'h3': S('h3', fontSize=12, leading=17, textColor=HexColor('#111827'),
                fontName='Helvetica-Bold', spaceBefore=10, spaceAfter=4),
        'body': S('body', fontSize=10, leading=15, textColor=GREY_LIGHT,
                  fontName='Helvetica', alignment=TA_JUSTIFY,
                  spaceBefore=4, spaceAfter=4),
        'bullet': S('bullet', fontSize=10, leading=15, textColor=GREY_LIGHT,
                    fontName='Helvetica', leftIndent=14, spaceBefore=2,
                    spaceAfter=2, bulletIndent=4),
        'caption': S('caption', fontSize=8, leading=11, textColor=GREY_MID,
                     fontName='Helvetica', alignment=TA_CENTER, spaceAfter=6),
        'code': S('code', fontSize=8, leading=12, textColor=CODE_FG,
                  fontName='Courier', backColor=CODE_BG,
                  leftIndent=10, rightIndent=10, spaceBefore=6,
                  spaceAfter=6, borderPadding=(6, 8, 6, 8)),
        'callout': S('callout', fontSize=10, leading=15, textColor=WHITE,
                     fontName='Helvetica-Bold', alignment=TA_CENTER),
    }


# ── Custom Flowables ──────────────────────────────────────────────────────────

class ColorRect(Flowable):
    def __init__(self, w, h, color, radius=4):
        Flowable.__init__(self)
        self.w = w; self.h = h; self.color = color; self.radius = radius
    def draw(self):
        self.canv.setFillColor(self.color)
        self.canv.roundRect(0, 0, self.w, self.h, self.radius, fill=1, stroke=0)


class SectionBanner(Flowable):
    def __init__(self, number, title, width, styles):
        Flowable.__init__(self)
        self.number = number; self.title = title
        self.width = width; self.styles = styles; self.height = 36
    def wrap(self, availW, availH):
        return self.width, self.height
    def draw(self):
        c = self.canv
        c.setFillColor(PURPLE_DIM)
        c.roundRect(0, 0, self.width, self.height, 6, fill=1, stroke=0)
        c.setStrokeColor(PURPLE); c.setLineWidth(1.2)
        c.roundRect(0, 0, self.width, self.height, 6, fill=0, stroke=1)
        pill_w = 28
        c.setFillColor(PURPLE)
        c.roundRect(10, 6, pill_w, 24, 4, fill=1, stroke=0)
        c.setFillColor(WHITE); c.setFont('Helvetica-Bold', 11)
        c.drawCentredString(10 + pill_w/2, 14, self.number)
        c.setFillColor(WHITE); c.setFont('Helvetica-Bold', 14)
        c.drawString(48, 13, self.title)


class InfoBox(Flowable):
    def __init__(self, label, text, width, color=GREEN):
        Flowable.__init__(self)
        self.label = label; self.text = text
        self.width = width; self.color = color
        # Wrap to fit the box width instead of hard-truncating the sentence.
        # ~100 chars/line is a safe fit for 8pt Helvetica across a full-width box.
        self._lines = textwrap.wrap(text, width=100) or ['']
        self._height = 20 + 12 * len(self._lines) + 6
    def wrap(self, availW, availH):
        return self.width, self._height
    def draw(self):
        c = self.canv
        h = self._height
        bg = (HexColor('#1a2a1a') if self.color == GREEN else
              HexColor('#2a1a1a') if self.color == RED else
              HexColor('#2a2a1a'))
        c.setFillColor(bg)
        c.roundRect(0, 0, self.width, h, 5, fill=1, stroke=0)
        c.setStrokeColor(self.color); c.setLineWidth(1)
        c.roundRect(0, 0, self.width, h, 5, fill=0, stroke=1)
        c.setFillColor(self.color); c.rect(0, 0, 4, h, fill=1, stroke=0)
        c.setFillColor(self.color); c.setFont('Helvetica-Bold', 9)
        c.drawString(12, h - 14, self.label)
        # Body text sits on the same dark box as the label above, so it must be
        # light, not GREY_LIGHT (a dark navy meant for text on a *white* page).
        c.setFillColor(TBL_LIGHT); c.setFont('Helvetica', 8)
        y = h - 28
        for line in self._lines:
            c.drawString(12, y, line)
            y -= 11


# ── Helper ────────────────────────────────────────────────────────────────────

def P(text, style):   return Paragraph(text, style)
def B(text, style):   return Paragraph('<bullet>*</bullet> ' + text, style)
def HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6):
    return HRFlowable(width='100%', thickness=thickness, color=color,
                      spaceBefore=spaceB, spaceAfter=spaceA)
def SP(n=6):          return Spacer(1, n)
def banner(num, title, styles, doc_w):
    return SectionBanner(num, title, doc_w, styles)
def code_block(text, styles):
    lines = text.strip()
    return P('<font face="Courier" size="8"><pre>' + lines + '</pre></font>', styles['code'])

# Plain strings inside a reportlab Table do NOT word-wrap to fit the column —
# a line too wide for its cell just overflows past the cell/page edge instead
# of reflowing, which reads as "the text got cut off". Every table and step
# cell below is therefore wrapped in a Paragraph, which DOES wrap correctly.

_PSTYLE_CACHE = {}

def _pstyle(color, bold=False, size=8, mono=False, center=False):
    key = (getattr(color, 'hexval', lambda: str(color))(), bold, size, mono, center)
    if key not in _PSTYLE_CACHE:
        if mono:
            font = 'Courier-Bold' if bold else 'Courier'
        else:
            font = 'Helvetica-Bold' if bold else 'Helvetica'
        _PSTYLE_CACHE[key] = ParagraphStyle(
            'tc_%d' % len(_PSTYLE_CACHE), fontName=font, fontSize=size,
            leading=size + 3.2, textColor=color,
            alignment=(TA_CENTER if center else TA_LEFT))
    return _PSTYLE_CACHE[key]

def _wrap_cell(val, color, bold=False, mono=False, center=False, size=8):
    if isinstance(val, Flowable):
        return val
    text = (str(val).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                     .replace('\n', '<br/>'))
    return Paragraph(text, _pstyle(color, bold, size, mono, center))

def _norm(i, n):
    return i if i >= 0 else n + i

def make_tbl(data, widths, extra_cmds=None):
    extra_cmds = extra_cmds or []
    nrows, ncols = len(data), (len(data[0]) if data else 0)
    default_size = 8

    # Pull per-cell TEXTCOLOR / mono-FONTNAME / centre-ALIGN / table-wide FONTSIZE
    # overrides out of extra_cmds so they can be baked into each cell's Paragraph
    # (a TableStyle TEXTCOLOR command has no effect once a cell is a Paragraph —
    # the Paragraph's own font colour wins).
    color_at, mono_at, bold_at, center_at = {}, {}, {}, {}
    for cmd in extra_cmds:
        op = cmd[0]
        (c0, r0), (c1, r1) = cmd[1], cmd[2]
        c0, c1 = _norm(c0, ncols), _norm(c1, ncols)
        r0, r1 = _norm(r0, nrows), _norm(r1, nrows)
        for r in range(r0, r1 + 1):
            for c in range(c0, c1 + 1):
                if op == 'TEXTCOLOR':
                    color_at[(r, c)] = cmd[3]
                elif op == 'FONTNAME':
                    if 'Courier' in cmd[3]:
                        mono_at[(r, c)] = True
                    if 'Bold' in cmd[3]:
                        bold_at[(r, c)] = True
                elif op == 'ALIGN' and cmd[3] == 'CENTER':
                    center_at[(r, c)] = True
                elif op == 'FONTSIZE':
                    default_size = cmd[3]

    wrapped = []
    for r, row in enumerate(data):
        new_row = []
        for c, val in enumerate(row):
            if r == 0:
                color = color_at.get((r, c), WHITE)
                new_row.append(_wrap_cell(val, color, True, mono_at.get((r, c), False),
                                           center_at.get((r, c), False), default_size))
            else:
                color = color_at.get((r, c), TBL_LIGHT)
                new_row.append(_wrap_cell(val, color, bold_at.get((r, c), False),
                                           mono_at.get((r, c), False),
                                           center_at.get((r, c), False), default_size))
        wrapped.append(new_row)

    # Structural commands only — colour/font/align are now baked into the
    # Paragraphs above, but BACKGROUND (e.g. a highlighted column) still applies.
    cmds = [
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('VALIGN',        (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]
    for cmd in extra_cmds:
        if cmd[0] in ('BACKGROUND', 'VALIGN', 'TOPPADDING', 'BOTTOMPADDING', 'LEFTPADDING'):
            cmds.append(cmd)

    tbl = Table(wrapped, colWidths=widths)
    tbl.setStyle(TableStyle(cmds))
    return tbl

def step_tbl(num, title, desc, color=PURPLE):
    numcell  = _wrap_cell(num, WHITE, bold=True, center=True, size=9)
    textcell = _wrap_cell(title, TBL_LIGHT, bold=True, size=8.5)
    desccell = _wrap_cell(desc, TBL_LIGHT, size=8)
    data = [[numcell, [textcell, Spacer(1, 2), desccell]]]
    t = Table(data, colWidths=[0.8*cm, DOC_W - 0.8*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (0, 0), color),
        ('BACKGROUND',    (1, 0), (1, 0), HexColor('#1a1a1f')),
        ('VALIGN',        (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING',    (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING',   (0, 0), (0, 0), 4),
        ('LEFTPADDING',   (1, 0), (1, 0), 8),
        ('GRID',          (0, 0), (-1, -1), 0.3, GREY_DARK),
    ]))
    return t

# ── Page templates ────────────────────────────────────────────────────────────

def make_header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(BG_MID)
    canvas.rect(0, PAGE_H - 1.4*cm, PAGE_W, 1.4*cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(0, PAGE_H - 1.4*cm, PAGE_W, 2, fill=1, stroke=0)
    canvas.setFillColor(GREY_MID); canvas.setFont('Helvetica', 8)
    canvas.drawString(MARGIN, PAGE_H - 1.0*cm,
        'Kryptark  Post-Quantum Encrypted Chat on X1 Blockchain')
    canvas.setFillColor(PURPLE_LIGHT)
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.0*cm, 'TECHNICAL WHITE PAPER v7.1')
    canvas.setFillColor(BG_MID)
    canvas.rect(0, 0, PAGE_W, 1.2*cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(0, 1.2*cm, PAGE_W, 1.5, fill=1, stroke=0)
    canvas.setFillColor(GREY_MID); canvas.setFont('Helvetica', 8)
    canvas.drawString(MARGIN, 0.45*cm,
        '2026 Kryptark  Built on the xchat protocol  All cryptographic primitives are NIST-standardised or IETF-specified')
    canvas.setFillColor(PURPLE_LIGHT)
    canvas.drawRightString(PAGE_W - MARGIN, 0.45*cm, 'Page ' + str(doc.page))
    canvas.restoreState()


def make_cover_footer(canvas, doc):
    canvas.saveState()
    canvas.setFillColor(PURPLE)
    canvas.rect(0, 0, PAGE_W, 0.6*cm, fill=1, stroke=0)
    canvas.restoreState()


# ── Content ───────────────────────────────────────────────────────────────────

def build_story(styles, doc_w):
    story = []
    S = styles

    # ════════════════════════════════════════════════════════════════════════
    # COVER
    # ════════════════════════════════════════════════════════════════════════

    story += [
        ColorRect(doc_w, 6*cm, BG_DARK), SP(20),
        P('Kryptark', S['cover_title']),
        P('Post-Quantum Encrypted Chat on X1 Blockchain', S['cover_sub']),
        SP(8),
        HR(color=PURPLE, thickness=2, spaceB=10, spaceA=10),
        P('ML-KEM-768  ML-DSA-65 + Ed25519  AES-256-GCM  HKDF-SHA256  PQ Stealth Payments  IPFS Archive  Sovereign Identity',
          S['cover_tagline']),
        P('Federation  X1 Sovereign Stack  X1 ID Names  Arks  Self-Custodial AI Agents  PQ Calls  Mobile Onboarding',
          S['cover_tagline']),
        SP(30),
        P('TECHNICAL WHITE PAPER', S['cover_meta']),
        P('Version 7.1  ' + datetime.date.today().strftime('%B %Y'), S['cover_meta']),
        SP(10),
        HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6),
    ]

    cover_data = [
        ['Component', 'Technology', 'Standard'],
        ['Key Exchange',      'ML-KEM-768 (Kyber)',                       'NIST FIPS 203'],
        ['Signing',            'Hybrid ML-DSA-65 + Ed25519',               'NIST FIPS 204 / RFC 8032'],
        ['Symmetric Enc.',     'AES-256-GCM',                              'NIST SP 800-38D'],
        ['Key Derivation',     'HKDF-SHA256',                              'RFC 5869'],
        ['Stealth Payments',   'ML-KEM-768 + HKDF (one-time address)',     'NIST FIPS 203'],
        ['File Transfer',      'ML-KEM-768 (v3); legacy formats read-only','NIST FIPS 203'],
        ['Message Archive',    'HKDF-SHA256 self-derived (v2)',            'PQ-safe, no DH/KEM'],
        ['Sovereign Identity',  'contactId via HKDF',                       'Wallet-unlinkable'],
        ['Mobile Onboarding',  'Soft wallet + WebAuthn passkey',           'FIDO2 PRF extension'],
        ['Federation',         'xCFP relay protocol',                      'Ed25519 + ML-DSA-65'],
        ['Human-readable names','X1 ID (.x1, id.x1.xyz) + X1NS (.xnt/.xen)', 'NFT-holder ownership'],
        ['Transport',          'TLS 1.3 X25519MLKEM768 (hybrid)',          'Relay + federation'],
        ['Group Conversations','Pairwise fan-out, no shared key',          'No re-keying on removal'],
        ['AI Trading Agents',  'Self-custodial, own PQ identity + wallet', 'Owner policy, runtime-enforced'],
        ['Voice/Video/Screen', 'Per-frame AES-256-GCM, ephemeral ML-KEM-768', 'Inside DTLS-SRTP'],
        ['Blockchain',         'Solana-compatible / X1 Mainnet',           'Anchor Framework'],
    ]
    story.append(make_tbl(cover_data, [doc_w*0.28, doc_w*0.38, doc_w*0.34]))
    story += [
        SP(16),
        P('Live at https://kryptark.com  X1 Mainnet  Federated Relay Network', S['cover_meta']),
        PageBreak(),
    ]

    # ════════════════════════════════════════════════════════════════════════
    # TABLE OF CONTENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(P('Table of Contents', S['h1']))
    story.append(HR(color=PURPLE, thickness=1.5, spaceB=8, spaceA=8))

    toc = [
        ('1',  'Introduction and Mission',                                    '3'),
        ('2',  'The Problem with Current Messaging Platforms',                '4'),
        ('3',  'Architecture Overview',                                       '6'),
        ('4',  'Cryptographic Protocol in Depth',                             '7'),
        ('5',  'Sovereign Identity: Zero Wallet Linkage',                     '9'),
        ('6',  'Onboarding Without a Browser Extension',                      '11'),
        ('7',  'WebSocket Authentication: Hybrid Challenge-Response',        '13'),
        ('8',  'Message Flow and Group Conversations',                       '14'),
        ('9',  'IPFS Message Archive: Permanent Encrypted History',           '16'),
        ('10', 'File Transfer: E2E Encrypted IPFS',                           '17'),
        ('11', 'Decentralised Storage: Today and the Roadmap',                '18'),
        ('12', 'Payments: Direct Transfers and Stealth Unlinkability',        '20'),
        ('13', 'Per-Payment Encrypted Receipts',                              '21'),
        ('14', 'Voice and Video Calls: Post-Quantum Frame Encryption',       '22'),
        ('15', 'Server Architecture: The Thin Relay',                         '23'),
        ('16', 'Federation: The xCFP Relay Network',                         '24'),
        ('17', 'X1 ID: Human-Readable Names for contactIds',                 '26'),
        ('18', 'X1 Sovereign Stack: Four-Layer Decentralised Internet',      '28'),
        ('19', 'AI Agent Protocol',                                          '31'),
        ('20', 'Privacy Model: What Leaks and What Does Not',                '35'),
        ('21', 'Challenges in Building a Sovereign Privacy Stack',           '36'),
        ('22', 'Comparison with Other Messaging Platforms',                  '38'),
        ('23', 'Quantum Threat Landscape and Sovereign Identity Implications','39'),
        ('24', 'Technical Significance and Innovation',                      '40'),
        ('25', 'Client Integrity and the Trust Boundary',                    '41'),
        ('26', 'Roadmap and Next Steps + Conclusion',                        '43'),
    ]
    for num, title, pg in toc:
        story.append(P(
            '<font color="#7c3aed"><b>' + num + '.</b></font>  '
            '<font color="#1f2937">' + title + '</font>',
            S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S1 INTRODUCTION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('1', 'Introduction and Mission', S, doc_w))
    story += [SP(8), P(
        'Kryptark is a post-quantum encrypted, blockchain-anchored instant messaging '
        'platform built on the X1 blockchain. It combines six technology domains that '
        'have historically never appeared together in a single consumer product: '
        '<b>post-quantum cryptography</b>, <b>sovereign decentralised identity</b>, '
        '<b>zero-knowledge server architecture</b>, <b>privacy-preserving payments</b>, '
        '<b>federated relay network</b>, and a <b>four-layer decentralised internet stack</b>.',
        S['body']), SP(6),
        InfoBox('NAMING', 'Kryptark is the product. "xchat" is the protocol/engine name baked into the code, file names, and message tags below.', doc_w, AMBER),
        SP(6), P(
        'A note on naming, since both names appear throughout this document: the underlying '
        'protocol and engine were built under the internal name <b>xchat</b> — this is why '
        'source files, npm-style module names, on-chain program comments, and message-type '
        'tags (<font face="Courier">pq_message</font>, '
        '<font face="Courier">xchat-file-v3</font>, <font face="Courier">xchat-pq-v1</font>) '
        'all carry that name. The public product built on top of it is branded '
        '<b>Kryptark</b> — identity anchor transactions are signed with the memo '
        '"Kryptark &middot; Post-Quantum Identity &middot; ML-KEM-768 on X1", and the wallet '
        'signature that derives every key is requested against the string '
        '"Kryptark Post-Quantum Identity". Where this document quotes code or on-chain '
        'seeds, the xchat name is used verbatim for accuracy; everywhere else, Kryptark '
        'is the name of the product. The xchat protocol and engine were originally built by '
        '<b>Jack Levin</b>, founder of the X1 blockchain.', S['body']), SP(6), P(
        'The project was built in response to a convergence of threats that existing messaging '
        'platforms have failed to address. Centralised servers accumulate message histories, '
        'identity graphs, and encryption keys. Quantum computers are advancing toward breaking '
        'the elliptic-curve and RSA cryptography that underpins virtually every secure messaging '
        'system in use today. And the practice of using a wallet address as a user identity '
        'creates an immutable, permanent on-chain privacy leak for every Web3 user.',
        S['body']), SP(6),
        P('<b>Core Mission:</b>', S['h3']),
    ]
    for item in [
        'Deliver post-quantum-safe messaging -- key exchange, signatures, calls, payments and transport -- with fresh per-message key material, and be honest in this document about exactly what that does and does not guarantee (Section 4).',
        'Eliminate the server as a point of trust: the relay forwards ciphertext, keeps no history, logs no identifiers, and is checked by every client rather than trusted.',
        'Anchor identity on-chain without linking it to a wallet address or any real-world identity.',
        'Integrate payments natively: every conversation is also a payment channel, with full privacy available.',
        'Ensure permanent message history through encrypted IPFS archives, not held hostage by any server.',
        'Build a federated relay network so no single operator controls the infrastructure.',
        'Onboard anyone in a browser tab, with or without an existing wallet or extension.',
        'Provide a programmable AI agent interface so autonomous agents can participate as first-class citizens.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('LIVE', 'In production at https://kryptark.com on X1 mainnet. Any operator can run a federating relay with a single installer command (Section 25.3).', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S2 PROBLEM STATEMENT
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('2', 'The Problem with Current Messaging Platforms', S, doc_w))
    story += [SP(8),
        P('2.1  Centralised Trust is a Single Point of Failure', S['h2']),
        P('Signal, Telegram, WhatsApp, and iMessage all rely on centralised infrastructure. '
          'Even when end-to-end encryption is used, the servers retain metadata: who talked to '
          'whom, when, how frequently, and for how long. A court order, a rogue employee, or a '
          'data breach can expose the full social graph of every user.', S['body']),
        P('2.2  Quantum Computers Will Break Today\'s Crypto', S['h2']),
        P('The elliptic-curve Diffie-Hellman and RSA key exchanges that protect most messaging '
          'platforms today are vulnerable to Shor\'s algorithm. NIST finalised the first '
          'post-quantum standards in August 2024 (FIPS 203, 204, 205) because this threat is '
          'considered credible within the 10-15 year horizon. "Harvest now, decrypt later" attacks '
          'are already underway: adversaries record encrypted traffic today to decrypt once '
          'quantum hardware matures. Signatures matter too: once a classical signing key can be '
          'recovered from its public key, anything it authenticates can be forged.', S['body']),
        P('2.3  Wallet Address as Identity is a Privacy Catastrophe', S['h2']),
        P('In Web3, most dApps use the wallet address directly as the user identity. This creates '
          'a permanent, irreversible on-chain fingerprint. Every transaction, every contract '
          'interaction, every message is linked to that address forever. Kryptark breaks this link '
          'with a derived contactId that is cryptographically unlinkable to the wallet address.', S['body']),
        P('2.4  Payments Leak Identity On-Chain', S['h2']),
        P('Standard on-chain payments link sender and recipient wallet addresses permanently and '
          'publicly. Kryptark offers an optional stealth payment system that routes a payment through '
          'a one-time stealth address, breaking the on-chain link between the two parties.', S['body']),
        P('2.5  Message History Held Hostage by Servers', S['h2']),
        P('When a server goes down, your message history disappears. Kryptark\'s IPFS archive ensures '
          'encrypted conversation history is stored in a content-addressed network, with '
          'a pointer only its owner can follow, kept by the relay and optionally on-chain.', S['body']),
        P('2.6  Single-Operator Infrastructure is Censorship-Prone', S['h2']),
        P('Any messaging system with a single relay operator can be shut down, censored, or '
          'compelled by legal process to block users. Kryptark\'s federated relay network (xCFP) '
          'allows multiple independent operators to run relays that interoperate. No single '
          'operator can silence the network.', S['body']),
        P('2.7  "Connect a Wallet" is a Barrier, Not a Front Door', S['h2']),
        P('Requiring a browser extension wallet before a user can send a single message excludes '
          'most of the mobile web. Kryptark generates a wallet in the browser itself and protects '
          'it with a device passkey, so a new user can start messaging with nothing installed '
          'beforehand — see Section 6.', S['body']),
        SP(8),
    ]
    gap_data = [
        ['Feature',              'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'Kryptark'],
        ['E2E encryption',       'YES',    'Opt-in',   'YES',      'YES',    'YES'],
        ['Post-quantum crypto',  'Partial','NO',       'NO',       'NO',     'YES ML-KEM + ML-DSA'],
        ['No phone/email reg.',  'NO',     'NO',       'NO',       'NO',     'YES wallet or soft wallet'],
        ['Wallet-unlinkable ID', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No server key/history','NO',     'NO',       'NO',       'NO',     'YES relay only'],
        ['Stealth payments',     'NO',     'NO',       'NO',       'NO',     'YES optional, 2-tx unlinked'],
        ['Encrypted IPFS archive','NO',    'NO',       'NO',       'NO',     'YES'],
        ['Forward secrecy (ratchet)','YES','Opt-in',   'YES',      'YES',    'Roadmap (Section 26)'],
        ['Federated relays',     'NO',     'NO',       'NO',       'YES',    'YES xCFP'],
        ['No-extension onboarding','NO',   'NO',       'NO',       'NO',     'YES soft wallet + passkey'],
        ['Self-custodial AI agents','NO',  'Bots (3rd-party, custodial)','NO','NO', 'YES, own wallet + policy'],
    ]
    story.append(make_tbl(gap_data,
        [doc_w*0.28, doc_w*0.09, doc_w*0.10, doc_w*0.10, doc_w*0.09, doc_w*0.34],
        [('BACKGROUND',(5,1),(5,-1),PURPLE_DIM),
         ('TEXTCOLOR', (5,1),(5,-1),PURPLE_LIGHT),
         ('FONTNAME',  (5,1),(5,-1),'Helvetica-Bold'),
         ('ALIGN',     (1,0),(-1,-1),'CENTER'),
         ('FONTSIZE',  (0,0),(-1,-1),7.5)]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S3 ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('3', 'Architecture Overview', S, doc_w))
    story += [SP(8), P(
        'Kryptark follows a strict separation of concerns. The browser is the only place '
        'where plaintext and private keys ever exist. The relay server is a thin pipe that '
        'routes opaque ciphertext blobs. The blockchain provides tamper-evident identity '
        'commitment. IPFS stores encrypted file bytes and conversation archives. The xCFP '
        'federation layer enables relay-to-relay message delivery. The X1 Sovereign Stack '
        'layers name resolution, web hosting, and browser-native DNS on top. Each layer '
        'independently upholds the privacy model.', S['body']), SP(8)]

    arch_data = [
        ['Layer', 'Component', 'Role', 'Knows Plaintext?'],
        ['Client (Browser)', 'xchat-pq-crypto.js\nxchat.js',
         'Derive keys, encrypt/decrypt\nall messages and files', 'YES only layer'],
        ['Relay (Server)', 'server.js WebSocket /ws',
         'Route ciphertext by contactId\nQueue offline messages', 'NO opaque blobs only'],
        ['Federation (xCFP)', 'POST /api/relay/inbound\nEd25519 + ML-DSA signed envelope',
         'Relay-to-relay message delivery\nGossip peer discovery', 'NO ciphertext only'],
        ['Blockchain (X1)', 'xchat_pq_v2 (F3ydfN...KGh8) + xchat-sovereign\nPDA per contactId',
         'Commit identity key_hash\nBind signing key + PQ key commitment\nAnchor IPFS CIDs; relay trust chain', 'NO hashes only'],
        ['Names (mainnet)', 'X1 ID (id.x1.xyz) for .x1\nX1NS for .xnt / .xen',
         'Human-readable name -> contactId aliasing', 'NO hashes only'],
        ['IPFS', 'vault.x1.xyz (primary upload)\nRelay\'s own node (fallback + re-pin)',
         'Store encrypted message batches\nE2E file ciphertext', 'NO ciphertext only'],
        ['X1 Sovereign Stack', 'xchat-publish CLI\nChrome MV3 Extension\nx1-bootstrap',
         'Publish websites to IPFS\nResolve *.x1 names in browser\nBootstrap resolver for non-extension', 'NO'],
        ['WebRTC (P2P)', 'Per-frame AES-256-GCM (ML-KEM keys)\ninside DTLS-SRTP; STUN/TURN',
         'Peer media stream\nTURN relays packets it cannot read', 'Peers only E2E'],
    ]
    story.append(make_tbl(arch_data,
        [doc_w*0.15, doc_w*0.24, doc_w*0.35, doc_w*0.26],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(-1,1),(-1,1),GREEN),
         ('TEXTCOLOR',(-1,2),(-1,-1),RED),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',   (0,0),(-1,-1),'MIDDLE'),
         ('FONTSIZE', (0,0),(-1,-1),7.5),
         ('TOPPADDING',(0,0),(-1,-1),6),
         ('BOTTOMPADDING',(0,0),(-1,-1),6)]))
    story += [SP(10), P('Key Design Principles', S['h2'])]
    for item in [
        '<b>Server-Zero:</b> The relay routes messages without reading them. No message history is kept beyond a bounded offline queue, and relay logs carry no user identifiers.',
        '<b>Client-Sovereign Keys:</b> All private keys are derived in the browser. The server never receives a key.',
        '<b>Sovereign Identity:</b> Your contactId is HKDF-derived from your signing key and never reveals your wallet. Every on-chain anchor is paid by a disposable, separately funded address, never by your wallet (Section 5).',
        '<b>Per-Message Key Freshness:</b> Every message uses a fresh ML-KEM encapsulation against the recipient\'s static public key, giving ciphertext unlinkability -- not forward secrecy (Section 4.2).',
        '<b>Permanent Archive:</b> Conversation history encrypted on IPFS, with an optional on-chain pointer.',
        '<b>Federation:</b> Multiple independent relay operators, none can censor the network.',
        '<b>No hard extension requirement:</b> a browser-generated soft wallet gets a new user to the same identity, on the same chain, with the same guarantees.',
        '<b>Hybrid Post-Quantum Signatures:</b> Every application-layer signature is Ed25519 plus ML-DSA-65; both must verify, and a peer known to have a post-quantum key cannot be downgraded to Ed25519 alone.',
        '<b>Defence in Depth:</b> Encryption, authentication, routing privacy, and payment unlinkability are independent layers.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S4 CRYPTOGRAPHIC PROTOCOL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('4', 'Cryptographic Protocol in Depth', S, doc_w))
    story += [SP(8), P('4.1  Identity Derivation', S['h2']),
        P('When a user connects a wallet (or creates a soft wallet — Section 6), Kryptark requests '
          'a single deterministic signature of the string "Kryptark Post-Quantum Identity". This '
          '64-byte Ed25519 signature becomes the root entropy for all key derivation. '
          'The wallet is never touched again for messaging. Accounts created in-app use a random '
          '32-byte seed (or a passkey-derived one, Section 6) as the root instead.', S['body']),
        P('Because a wallet signature over a fixed public string is deterministic, anyone who '
          'could one day recover a wallet\'s private key from its public key could recompute it. '
          'An optional passphrase closes that path: when set, the root is first stretched with '
          'scrypt (N=2^15, r=8, salted by the signature itself), so the identity depends on a '
          'secret that never appears on chain. With no passphrase the derivation is unchanged.', S['body']),
        code_block(
            '// ML-KEM-768 keypair\n'
            'mlKemSeed    = HKDF-SHA256(walletSig, info="xchat-pq-v1-mlkem768", len=64)\n'
            '{mlKemPub, mlKemSec} = ML_KEM_768.keygen(mlKemSeed)\n\n'
            '// Ed25519 signing keypair\n'
            'signSeed     = HKDF-SHA256(walletSig, info="xchat-pq-v1-signing", len=32)\n'
            'signPrivKey  = signSeed\n'
            'signPubKey   = Ed25519.getPublicKey(signSeed)\n\n'
            '// stealthId: message-signing recipient binding only (not used for routing)\n'
            'stealthId    = SHA-256(mlKemPubKey)           // 32 bytes\n\n'
            '// contactId: public messaging identity (wallet-unlinkable)\n'
            'contactId    = HKDF-SHA256(signPrivKey, info="xchat-contact-id-v1", len=32)\n'
            'contactIdB58 = base58(contactId)\n\n'
            '// pdaSeed: private on-chain anchor seed, never shared\n'
            'pdaSeed      = HKDF-SHA256(signPrivKey, info="xchat-pda-seed-v1", len=32)\n\n'
            '// ML-DSA-65 (FIPS 204) post-quantum signing keypair, same root\n'
            'mlDsaSeed    = HKDF-SHA256(signPrivKey, info="xchat-pq-v2-mldsa65", len=32)\n'
            '{mlDsaPub, mlDsaSec} = ML_DSA_65.keygen(mlDsaSeed)\n\n'
            '// keyHash: MITM protection in contact bundles\n'
            'keyHash      = SHA-256(mlKemPubKey || signPubKey)',
        S),
        P('4.2  ML-KEM-768 Key Encapsulation', S['h2']),
        P('ML-KEM-768 (NIST FIPS 203) replaces Diffie-Hellman for key establishment. '
          'A fresh encapsulation is performed for every message, against the recipient\'s '
          '<b>static</b> ML-KEM-768 public key -- the same key re-derived from their one seed, '
          'permanently. This gives real per-message semantic security and ciphertext '
          'unlinkability (no shared secret is ever reused across two messages) -- but it is '
          '<b>not</b> forward secrecy. Decapsulation only ever needs that one long-term secret '
          'key, and there is no ratchet, so identity (seed) compromise retroactively decrypts '
          'every message ever sent to that identity that an attacker also captured (relay logs, '
          'an intercepted IPFS archive, or a malicious relay operator). Strict forward secrecy '
          'would need per-message or per-session ephemeral keys deleted after use on both sides '
          '-- a real protocol addition (a post-quantum ratchet), not yet built; see Section 26. '
          'Ciphertext is 1088 bytes vs 64 bytes for ECDH-P256.', S['body']),
    ]
    kem_data = [
        ['Parameter',              'ML-KEM-768',               'ECDH-P256 (classic)'],
        ['Public key size',        '1 184 bytes',              '64 bytes'],
        ['Ciphertext size',        '1 088 bytes',              '64 bytes'],
        ['Shared secret',          '32 bytes',                 '32 bytes'],
        ['Security level',         'NIST Level 3 (AES-192+)',  'NIST Level 1 (~AES-128)'],
        ['Quantum-safe',           'YES (lattice, Module-LWE)','NO (Shor breaks ECDH)'],
        ['Key freshness per use',  'YES (fresh encap/message)','Depends on the protocol built on top'],
        ['Forward secrecy',        'NO (needs a ratchet -- not built; see 4.2)', 'NO (needs a ratchet -- not built here either)'],
    ]
    story.append(make_tbl(kem_data, [doc_w*0.30, doc_w*0.35, doc_w*0.35],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('FONTNAME', (1,1),(-1,-1),'Courier'),
         ('BACKGROUND',(1,1),(1,-1),PURPLE_DIM),
         ('TEXTCOLOR', (1,1),(1,-1),PURPLE_LIGHT)]))
    story += [SP(8),
        P('4.3  AES-256-GCM Payload Encryption', S['h2']),
        code_block(
            'msgKey     = HKDF-SHA256(sharedSecret, info="xchat-pq-v1-msg", len=32)\n'
            'iv         = randomBytes(12)\n'
            'ciphertext = AES-256-GCM.encrypt(msgKey, iv, JSON.stringify(payload))\n'
            'blob       = iv || ciphertext  // opaque to relay', S),
        P('4.4  Hybrid Message Authentication: Ed25519 + ML-DSA-65', S['h2']),
        P('Each payload carries two signatures over the same content, timestamp, and binding '
          'identifier (the recipient\'s contactId for a 1:1 message, the group identifier for an '
          'Ark): an Ed25519 signature and an ML-DSA-65 (FIPS 204) signature under its own domain '
          'tag. Both live inside the AES-GCM ciphertext, invisible to the relay. A message without '
          'a valid signature is dropped.', S['body']),
        P('The rule that makes the hybrid meaningful is <b>anti-downgrade</b>. Once a peer\'s '
          'ML-DSA key is known -- or the chain shows they have committed one -- a valid ML-DSA '
          'signature is mandatory from them. Without that rule, an attacker able to forge Ed25519 '
          'could simply omit the post-quantum signature and pass as an older client. Before an '
          'Ed25519-only message is accepted, the client checks the chain for a commitment; if the '
          'chain cannot be read, the message is refused rather than waved through.', S['body']),
        code_block(
            'digest = SHA-256(content_bytes || timestamp_u64_be || bindId)\n'
            'sig    = Ed25519.sign(digest, signPrivKey)\n'
            'sig2   = ML_DSA_65.sign(SHA-256("xchat-mldsa-msg-v1" || digest), mlDsaSec)\n'
            '// Recipient: both must verify; sig2 REQUIRED once the peer\'s PQ key is known', S),
        P('The same hybrid pattern, each with its own domain tag so no signature can be replayed '
          'for another purpose, covers WebSocket authentication, relay registration, every '
          'identity-authenticated relay request, call signalling, payment receipts, published '
          'website manifests, and relay-to-relay federation.', S['body']),
        P('4.5  Key Derivation Layers', S['h2']),
        P('HKDF-SHA256 (RFC 5869) is used at every derivation boundary to ensure domain '
          'separation. Different info strings produce independent, non-correlatable keys from '
          'the same root material.', S['body']),
    ]
    kdf_data = [
        ['HKDF Context',             'Info String',                 'Output Use'],
        ['walletSig root',           '"xchat-pq-v1-mlkem768"',     'ML-KEM-768 seed (64 bytes)'],
        ['walletSig root',           '"xchat-pq-v1-signing"',      'Ed25519 seed (32 bytes)'],
        ['signPrivKey',              '"xchat-contact-id-v1"',      'contactId (32 bytes)'],
        ['signPrivKey',              '"xchat-pda-seed-v1"',        'private on-chain PDA seed'],
        ['signPrivKey',              '"xchat-storage-v1"',         'localStorage-at-rest AES key'],
        ['signPrivKey + salt=theirPub','"xchat-archive-v2"',       'self-owned IPFS archive key (v2, no DH)'],
        ['signPrivKey',              '"xchat-pq-v2-mldsa65"',      'ML-DSA-65 seed (32 bytes)'],
        ['ML-KEM ss + salt=SHA-256(ct)','"xchat-stealth-v2"',       'one-time stealth address seed'],
        ['signPrivKey + txSig salt', '"xchat-payment-receipt-v1"', 'receipt AES key'],
        ['ML-KEM sharedSecret',      '"xchat-pq-v1-msg"',         'per-message AES key'],
        ['ML-KEM sharedSecret',      '"...x1-file-v3"',           'file key (v3, PQ-safe)'],
    ]
    story.append(make_tbl(kdf_data, [doc_w*0.28, doc_w*0.34, doc_w*0.38],
        [('FONTNAME',(1,1),(-1,-1),'Courier'),
         ('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('FONTSIZE', (0,0),(-1,-1),7.5)]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S5 SOVEREIGN IDENTITY
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('5', 'Sovereign Identity: Zero Wallet Linkage', S, doc_w))
    story += [SP(8), P(
        'Kryptark\'s identity model solves a fundamental problem: how to publish a cryptographic '
        'identity that is verifiable and tamper-evident, without linking it to the wallet address '
        'that paid for it, and without linking it across different communication partners.',
        S['body']),
        P('The Three-Layer Identity Stack', S['h2']),
    ]
    id_data = [
        ['Layer',     'Identifier', 'Derived From',          'On-Chain',   'Wallet Linkable?'],
        ['Payment',   'Wallet addr','Key generation',        'YES always', 'IS the wallet'],
        ['Anchoring', 'pdaSeed',    'HKDF(signPrivKey)',     'YES (PDA)',  'NO: private seed'],
        ['Messaging', 'contactId',  'HKDF(signPrivKey)',     'NO',         'NO: separate derivation'],
    ]
    story.append(make_tbl(id_data, [doc_w*0.12, doc_w*0.16, doc_w*0.22, doc_w*0.20, doc_w*0.30],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(-1,2),(-1,3),GREEN),
         ('TEXTCOLOR',(-1,1),(-1,1),AMBER)]))
    story += [SP(8),
        P('The pdaSeed: On-Chain Anchor', S['h2']),
        P('The identity anchor PDA is keyed by the contactId itself, but the anchor is discovered '
          'and re-derived through a second, private HKDF output — pdaSeed — that is never shared '
          'with anyone, including contacts. This means an observer who has your contactId (which '
          'you hand out to message people) still cannot derive your message-archive PDAs without '
          'also holding your signing key. The identity PDA stores: contactId and '
          'key_hash = SHA-256(mlKemPubKey || signPubKey).', S['body']),
        P('Two further write-once records complete the anchor. The first binds the contactId to '
          'its Ed25519 signing key, and is accepted only with a signature by that key, verified by '
          'the chain\'s Ed25519 precompile. The second commits SHA-256 of the identity\'s ML-DSA-65 '
          'public key, and is accepted only with a signature by the bound signing key -- so once '
          'an identity is bound, nobody else can ever plant a post-quantum key for it. Both records '
          'are timestamped while Ed25519 is still sound, which is what will distinguish the '
          'genuine owner from anyone who later recovers a classical key.', S['body']),
        code_block(
            'walletSig --> HKDF --> signSeed --> signPrivKey\n'
            '                                        |\n'
            '                          contactId = HKDF(signPrivKey, "xchat-contact-id-v1")\n'
            '                          pdaSeed   = HKDF(signPrivKey, "xchat-pda-seed-v1")\n'
            '                                        |\n'
            '   Identity PDA = findProgramAddress(["xchat-id-v2", contactId (32 bytes)],\n'
            '                                     F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8)\n'
            '   Archive PDA  = findProgramAddress(["xchat-msg", pdaSeed, contactId],\n'
            '                                     F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8)\n'
            '   Sign-key PDA = ["xchat-sign-v1", contactId]     (possession-proven)\n'
            '   PQ key PDA   = ["xchat-pq-sign-v2", contactId]  (signed by the bound key)', S),
        P('The contactId: Messaging Identity', S['h2']),
        P('The contactId is derived from the Ed25519 signing key via HKDF with a distinct '
          'label. What users share with each other is a contact bundle: { contactId, mlKemPubKey, '
          'signPubKey, relayDomain, keyHash }. The wallet address is never in this bundle. '
          'keyHash = SHA-256(mlKemPubKey || signPubKey) provides MITM protection when adding a '
          'new contact.', S['body']),
        code_block(
            '// Contact bundle shared between users:\n'
            '{ contactId: base58(contactId), mlKemPubKey: base64, signPubKey: base64,\n'
            '  relayDomain: "kryptark.com", keyHash: base58(sha256(pk1||pk2)) }\n'
            '// No wallet address. No pdaSeed. No on-chain link exposed.', S),
        P('On-Chain Registration', S['h2']),
        P('Registration is required for new users on X1 mainnet, program '
          '<font face="Courier">F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8</font> ("xchat_pq_v2"). '
          'Anchor transactions are not paid by the user\'s wallet. Each kind of anchor (identity, '
          'archive pointers, agent memory) is paid by its own disposable address, derived from the '
          'identity and funded through the onboarding path rather than by a transfer from the '
          'wallet, so no on-chain record connects the wallet to the identity. The PDA data '
          'contains only contactId + key_hash. A separate identity record '
          '("identity v3", in the xchat-sovereign program) additionally binds a home relay domain '
          'and that relay\'s Ed25519 pubkey — see Section 16 for the trust chain this enables.', S['body']),
        P('The relay\'s GET /api/identity/contact/:contactId endpoint returns keys without '
          'the wallet address. Even a compromised relay database reveals only contactId to '
          'keys, not wallet to keys. And no client takes a relay\'s word for those keys: every '
          'path that adopts a contact\'s keys re-derives key_hash and checks it against the '
          'chain, failing closed on a mismatch, a missing anchor, or an unreachable chain.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S6 MOBILE / NO-EXTENSION ONBOARDING (NEW)
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('6', 'Onboarding Without a Browser Extension', S, doc_w))
    story += [SP(8), P(
        'A browser-extension wallet is unavailable on most phones and is friction even on desktop. '
        'Kryptark therefore supports creating an identity entirely within the app, with no extension '
        'and no prior on-chain balance. The resulting identity is not a lesser one: it uses the same '
        'key derivation, the same on-chain anchor, and the same post-quantum guarantees as an '
        'extension-wallet identity. Nothing downstream can tell the two apart, and neither can a relay.', S['body']),
        SP(6),
        P('6.1  Design Properties', S['h2']),
        P('The onboarding path is specified here by the properties it must hold rather than by its '
          'mechanism. The implementation is deliberately not documented in full.', S['body']),
    ]
    for label, text in [
        ('Self-custodial from the first moment',
         'Key material is generated on the device and never transmitted. No server, including the relay '
         'that assists with onboarding, ever holds or can reconstruct it.'),
        ('No pre-existing balance required',
         'A newly created identity cannot pay its own first transaction fee. Kryptark resolves this '
         'without custody: the user retains sole control of the keys throughout, and the assistance is '
         'strictly bounded, rate-limited, and cannot be redirected to any other purpose.'),
        ('Hardware-backed protection where available',
         'On devices with a platform authenticator, the recovery secret is protected by a key held in '
         'secure hardware and released only on biometric or PIN verification. The protecting key is '
         'never stored by the application and never leaves the device.'),
        ('Recovery independent of any server',
         'Recovery depends only on something the user holds. No relay, and no operator, participates in '
         'or can block account recovery.'),
        ('Cross-device by derivation, not by sync',
         'Where the platform supports it, the same identity can be re-derived on a new device without any '
         'server-held backup, because the identity is a deterministic function of a secret the user '
         'controls rather than a record stored somewhere.'),
    ]:
        story.append(P('<b>' + label + '.</b> ' + text, S['body']))
        story.append(SP(4))
    story += [SP(6), P(
        'What matters for the security model is the invariant, not the mechanism: at no point does any '
        'server hold key material, and at no point does the ability to message, recover, or move funds '
        'depend on a relay behaving honestly.', S['body']), SP(10)]

    story.append(banner('7', 'WebSocket Authentication: Hybrid Challenge-Response', S, doc_w))
    story += [SP(8), P(
        'A contactId is public, so knowing one must never be enough to receive its messages. '
        'The relay requires proof of possession of the identity\'s signing keys before activating '
        'any WebSocket connection: an Ed25519 signature over a fresh nonce and, once the identity '
        'has a post-quantum key, an ML-DSA-65 signature under its own domain tag as well.', S['body']),
        P('Authentication Flow', S['h2']),
    ]
    for num, title, desc in [
        ('1', 'Client connects',
         'wss://.../ws?contactId=<contactIdB58> -- connection not yet active'),
        ('2', 'Server lookup',
         'identityMap[contactId] --> signPubKey. Unknown contactId --> close 1008 "Unknown contactId"'),
        ('3', 'Challenge issued',
         '{ type: "auth_challenge", nonce: <32-byte random, base64url> } sent to client'),
        ('4', 'Client signs',
         'sig = Ed25519.sign(nonce, signPrivKey)\nsig2 = ML_DSA_65.sign("xchat-mldsa-wsauth-v1" || nonce, mlDsaSec)\n--> { type: "auth_response", sig, sig2 }'),
        ('5', 'Server verifies',
         'Ed25519 sig against the registered signPubKey; sig2 against the registered ML-DSA key.\nOnce an identity has a PQ key, a missing or invalid sig2 is a failure -- identically for identities\nlooked up from another relay through federation.'),
        ('6', 'Connection activated',
         'auth_success --> state.relayWs set, updateConnectionStatus(true), offline queue flushed. auth_failure or 10s timeout --> 1008'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(8),
        P('Security Properties', S['h2']),
    ]
    for item in [
        'Relay never sees the wallet address during WebSocket authentication.',
        'Domain-separated: an authentication signature can never be replayed as a message or request signature.',
        'One live connection per identity. A second session for the same identity displaces the first; the client stops reconnecting after a repeated displacement and tells the user the account is open elsewhere, rather than letting two sessions fight.',
        'Existing connections are only displaced after new connection fully authenticates -- prevents displacement DoS.',
        'WS onopen does NOT activate the connection: activation waits for auth_success message.',
        '10-second timeout prevents hanging connections from consuming relay resources.',
        'Relay stores signPubKey in identityMap keyed by contactId: the two are never linked to a wallet.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('KEY PROPERTY', 'Relay authenticates users by contactId + hybrid Ed25519/ML-DSA signature. Wallet address is never seen.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S8 MESSAGE FLOW
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('8', 'Message Flow and Group Conversations', S, doc_w))
    story += [SP(8), P('Sending a Message', S['h2'])]
    for num, title, desc in [
        ('1', 'Key Exchange',
         'ML_KEM_768.encapsulate(recipientMlKemPubKey) --> (kemCt: 1088 bytes, sharedSecret: 32 bytes). Fresh per message.'),
        ('2', 'Match Tag',
         'matchTag = HMAC-SHA256(sharedSecret, "xchat-pq-v1-tag")[0:8] --> 8-byte routing hint.'),
        ('3', 'Sign Content',
         'digest = SHA-256(content || timestamp_u64_be || recipientContactId)\nsig = Ed25519.sign(digest, signPrivKey);  sig2 = ML-DSA-65 over the domain-tagged digest'),
        ('4', 'Encrypt',
         'msgKey = HKDF-SHA256(sharedSecret, "xchat-pq-v1-msg", 32)\niv = randomBytes(12)\nblob = iv || AES-256-GCM.encrypt(msgKey, iv, payload_json)'),
        ('5', 'Relay',
         'POST /api/relay { to: contactId, type: "pq_message", kemCt, matchTag, blob }'),
        ('6', 'Delivery / Federation',
         'Relay looks up contactId --> relayDomain in identityMap.\nIf relayDomain == RELAY_DOMAIN: deliver to local WebSocket or queue.\nIf relayDomain is a remote relay: forward via xCFP (see Section 16).\nRelay never reads kemCt, matchTag, or blob.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(6),
        P('Offline Queue', S['h2']),
        P('If the recipient is offline, the relay queues pq_message type blobs with a 7-day TTL, '
          'bounded both by count (200 per contactId) and by bytes (a per-recipient and a '
          'relay-wide budget, so memory use is independent of message size). The queue is '
          'persisted to disk, owner-readable only, so it survives relay restarts. The queue is flushed immediately when the recipient authenticates '
          'via WebSocket. Other message types (typing indicators, read receipts, call signals) '
          'are dropped when the recipient is offline.', S['body']),
        P('Delivery Confirmation', S['h2']),
        P('A relay reporting "delivered" only means the recipient\'s socket looked open at '
          'send time, not that the recipient\'s client actually processed the message. After '
          'signature verification succeeds on the receiving side, the recipient sends a small '
          'plaintext acknowledgement back through the relay; the sender waits briefly for it '
          'and retries once if it does not arrive, then leaves the durable offline queue above '
          'to guarantee eventual delivery. A WebSocket heartbeat independently detects a '
          'silently-dropped connection (a network change with no clean disconnect) within '
          'seconds rather than leaving a dead connection marked as live indefinitely.', S['body']),
        SP(6), P('Group Conversations ("Arks")', S['h2']),
        P('A group conversation is not built on a shared encryption key. Instead, sending a '
          'group message performs the exact same ML-KEM encapsulation, signing, and AES-GCM '
          'encryption described above independently for each member -- N individually-'
          'encrypted envelopes reusing the identical 1:1 message path, with the signature bound '
          'to the shared group identifier instead of a single recipient. Nothing in what the '
          'relay sees names the group, its name, or its purpose; it does see that a set of '
          'envelopes was sent together (see "Fan-Out at Scale" below).', S['body']),
        P('This has a direct consequence for membership: removing someone from a group needs '
          'no re-keying, because there is no shared key to rotate -- they simply stop being '
          'included in future fan-out. The tradeoff is that this does not scale to very large '
          'channels the way a shared-key scheme would (message cost is O(N) per send), and a '
          'relay can observe that envelopes belong to one fan-out even though it cannot read any '
          'of them -- a disclosed, accepted limitation of this design choice rather than an '
          'oversight.', S['body']),
        P('Joining requires an explicit invitation and an explicit accept, not automatic '
          'membership on first contact. Group voice and video calls use a mesh topology, '
          'reusing the same call-signaling and privacy-mode infrastructure as 1:1 calls '
          '(Section 14). Group files use a single symmetric key for the file itself (one IPFS '
          'upload instead of N), with that key embedded inside each member\'s already '
          'individually-encrypted message rather than transmitted separately.', S['body']),
        P('Invite Links', S['h2']),
        P('An Ark can also be joined through a link. Because an invitation carries the full member '
          'roster, a link that admitted its holder would hand the membership list to anyone who '
          'found it. A Kryptark invite link is therefore a capability to <b>request</b>, never to '
          'join: it carries an opaque random token and the creator\'s public contactId -- no group '
          'identifier, name, or roster -- in the URL fragment, which browsers never send to any '
          'server. Opening it sends an ordinary encrypted request to the creator, who approves or '
          'ignores it. Unknown or revoked tokens are met with silence, so a link cannot be used to '
          'probe which tokens exist. No relay is involved in issuing or resolving links.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S9 IPFS ARCHIVE
    # ════════════════════════════════════════════════════════════════════════

    story += [SP(8),
        P('Fan-Out at Scale', S['h2']),
        P('Because there is no shared group key, a message to an Ark of N members is N independently '
          'encapsulated envelopes. Delivering those as N separate requests made group size a transport '
          'problem rather than a cryptographic one: a large Ark could exhaust a sender\'s request budget '
          'part-way through a fan-out. Kryptark therefore submits a fan-out as a single batched request '
          'that the relay expands.', S['body']),
        P('This changes transport only. Each member still receives their own ciphertext, there is still '
          'no shared key, and removing a member still requires no re-keying. The batch interface is '
          'bounded by design -- a capped number of envelopes per request, duplicate recipients rejected, '
          'and cost accounted per envelope rather than per request, so batching buys round-trips and '
          'never additional budget. Per-envelope results are returned, so a partial failure is visible '
          'to the sender rather than reported as success.', S['body']),
        P('Membership rules are applied by every client that receives an Ark message. Only a member may '
          'change the member list, only the creator may replace it outright, and a member may be removed '
          'only by the creator or by themselves. Messages from anyone not on the list are discarded, so '
          'knowing an Ark\'s identifier gives an outsider neither a voice in it nor a copy of its traffic.', S['body']),
        P('Every message carries a signed message identifier and timestamp. A message older than the '
          'relay\'s eight-day delivery window, or dated more than a day ahead, is refused, and each '
          'identifier is accepted once. Agents keep the identifiers they have handled in their encrypted '
          'memory, so a relay cannot replay last week\'s instructions to an agent after it restarts.', S['body']),
        SP(10)]

    story.append(banner('9', 'IPFS Message Archive: Permanent Encrypted History', S, doc_w))
    story += [SP(8), P(
        'Kryptark stores conversation history in a cryptographically linked list of AES-256-GCM '
        'encrypted batches on IPFS. The home relay keeps a '
        'signed pointer to the newest batch, and the user can also anchor it on X1. '
        'The current archive encryption (v2) derives each party\'s key purely from their own '
        'identity key — no Diffie-Hellman or KEM exchange is involved, which removes an entire '
        'class of cross-party key-agreement bugs and is simpler to reason about under a quantum '
        'adversary model.', S['body']),
        P('Archive Encryption (v2 — current)', S['h2']),
        code_block(
            '// Each party derives their OWN key — asymmetric by design.\n'
            '// A never needs anything from B to encrypt/decrypt A\'s own batches.\n'
            'convKeyV2 = HKDF-SHA256(ikm=mySignPrivKey, salt=theirSignPubKey,\n'
            '                        info="xchat-archive-v2", len=32)\n\n'
            '// Each batch (JSON with prev_cid pointer) is AES-256-GCM encrypted\n'
            'batch = { v:1, from, contact, seq, prev_cid, archived_at, msgs:[...] }\n'
            'encrypted = AES-256-GCM.encrypt(convKeyV2, iv, JSON.stringify(batch))', S),
        P('Archive segments written in the older v1 format, whose key came from an X25519 '
          'exchange, are not readable under v2: they fail AES-GCM authentication on restore and '
          'are skipped, so they can never be mistaken for valid history.', S['body']),
        P('Archive Lifecycle', S['h2']),
    ]
    arch_data2 = [
        ['Trigger',                  'IPFS Upload','On-Chain Anchor','Notes'],
        ['Every 10 minutes',         'YES',        'NO',             'No wallet popup: silent background'],
        ['After 50 new messages',    'YES',        'NO',             'BATCH_MSG_THRESHOLD guard'],
        ['On clean logout',          'YES',        'If enabled',     'Off by default. One anchor per conversation with new messages; paid by a disposable address, no wallet popup'],
        ['On login (catch-up)',       'NO',        'If enabled',     'Anchors anything uploaded but not yet anchored (force-quit)'],
    ]
    story.append(make_tbl(arch_data2, [doc_w*0.30, doc_w*0.14, doc_w*0.18, doc_w*0.38],
        [('TEXTCOLOR',(1,1),(1,1),GREEN),
         ('TEXTCOLOR',(2,1),(2,2),RED),
         ('TEXTCOLOR',(2,3),(2,4),GREEN)]))
    story += [SP(6),
        P('After every upload the client also leaves a signed archive hint with its home relay '
          '(conversation ID, CID, sequence number). The conversation ID is derived from the user\'s '
          'signing key, on the relay and on chain alike, so neither shows whom the conversation is '
          'with. A new device uses the hint to find the newest batch.', S['body']),
        P('A pointer is treated as a claim. On-chain pointers are authorised with Ed25519, the only '
          'scheme X1 verifies, so they are not post-quantum. The client therefore accepts one only '
          'if the batch it names decrypts under its own key, belongs to that conversation, and '
          'carries the sequence number the pointer states. An attacker able to forge Ed25519 could '
          'hide a backup, but could not read it, alter it, or pass off an older one as current.', S['body']),
        InfoBox('KEY PROPERTY', 'IPFS sees only ciphertext. No keys, no plaintext, no identity of uploader.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S10 FILE TRANSFER
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('10', 'File Transfer: E2E Encrypted IPFS', S, doc_w))
    story += [SP(8), P(
        'File transfer has three format generations in the codebase. v3 is post-quantum and is '
        'the current default; v1/v2 remain readable only for backward compatibility with files '
        'sent before v3 shipped.', S['body']),
        P('10.1  v3 (current) — ML-KEM-768', S['h2']),
        P('Every new file transfer encapsulates a fresh ML-KEM-768 shared secret to the '
          'recipient\'s post-quantum public key — the same primitive used for messages. '
          'Files at or below 5 MB upload as a single encrypted blob; larger files are split into '
          '5 MB chunks so only one chunk is ever held in memory, with per-chunk keys derived from '
          'the same file key so no chunk reuses another chunk\'s keystream.', S['body']),
        code_block(
            '{ kemCt, sharedSecret } = ML_KEM_768.encapsulate(recipientMlKemPubKey)  // 1088-byte ct\n'
            'fileKey = HKDF-SHA256(sharedSecret, info="x1-msg-v1-x1-file-v3", len=32)\n'
            'ct      = AES-256-GCM.encrypt(fileKey, iv, fileBytes)\n'
            'cid     = add to vault.x1.xyz (bounded wait), else the relay\'s own IPFS node\n\n'
            '// Attachment in encrypted chat message (<=5 MB):\n'
            '{ type:"xchat-file-v3", cid, name, mime, size, iv, kemCt }\n'
            '// >5 MB: { type:"xchat-file-v3", chunks:[{cid,iv},...], kemCt }\n'
            '// one KEM ciphertext covers every chunk; per-chunk keys derive from fileKey', S),
        P('10.2  Legacy Formats and Ark Files', S['h2']),
        P('The client can still open files in the two older formats (v1/v2), which derived their '
          'key from an X25519 exchange. It cannot create them: the send path is v3 only. Files '
          'shared in an Ark use a variant (v3g) that encrypts the file once under a random key and '
          'carries that key inside each member\'s individually ML-KEM-encrypted message, so a '
          'large Ark costs one upload rather than one per member.', S['body']),
        P('10.3  Personal Vault (Bookmarks) — Self-Encrypted', S['h2']),
        P('A separate "vault" feature lets a user store a file that only they can ever decrypt '
          '— no recipient, no shared secret. The key is derived purely from the owner\'s own '
          'private key, so even someone holding the CID cannot decrypt it without the owner\'s '
          'key. No key exchange is involved at all -- the key is an HKDF-SHA256 output of a '
          'secret that never leaves the owner\'s device -- so there is nothing in transit for a '
          'quantum adversary to attack.', S['body']),
        code_block(
            'selfKey = HKDF-SHA256(ownPrivateKey, info="x1-bookmark-v1", len=32)\n'
            'ct      = AES-256-GCM.encrypt(selfKey, iv, fileBytes)\n'
            '// { type:"xchat-bookmark-v1", cid, name, mime, size, iv } — owner-only, ever', S),
        P('Link Previews', S['h2']),
        P('Link previews are <b>off by default</b>. Fetching a preview necessarily tells whoever '
          'fetches it which URL was shared, and a URL is often as revealing as the message around '
          'it. A sender who turns previews on fetches the preview through the relay (so the target '
          'site never sees the sender\'s address) and embeds it in the encrypted message; '
          'recipients render that embedded copy and never contact the relay or the site. The '
          'relay\'s fetcher resolves every hostname itself, refuses private, loopback, link-local '
          'and metadata addresses, pins the connection to the validated address, and re-checks on '
          'every redirect.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S11 DECENTRALISED STORAGE ROADMAP (NEW)
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('11', 'Decentralised Storage: Today and the Roadmap', S, doc_w))
    story += [SP(8), P(
        'Message archives, file transfers, the personal vault, agent memory snapshots and website '
        'publishing all store ciphertext on IPFS. Confidentiality never depends on where that '
        'ciphertext lives -- it is guaranteed by the encryption in Sections 4, 9 and 10. What the '
        'storage layer has to provide is availability, and that is designed so no single gateway '
        'is required.', S['body']),
        P('How Content Is Stored', S['h2']),
    ]
    for item in [
        '<b>Upload:</b> clients upload to vault.x1.xyz first, with a bounded wait. If it does not answer, the upload goes to the connected relay\'s own IPFS node instead, so an unavailable gateway costs seconds rather than a failed send.',
        '<b>Second copy:</b> after every upload the client asks its relay to pin the same CID, so an independent copy exists immediately.',
        '<b>Reads:</b> clients try an ordered list of gateways, starting with the relay\'s own node, each with its own timeout. Every fetch is size-capped (10 MB for archive batches, 50 MB for files) so a malicious CID cannot exhaust memory.',
        '<b>The relay is a cache, not an archive:</b> relay pins are 30-day leases. After that the relay drops its copy and reclaims the space. Content that also lives on vault.x1.xyz is unaffected; content whose only copy was on the relay is gone. The relay serves only what it already stores, never fetching arbitrary IPFS content on a user\'s behalf.',
        '<b>Bounded growth:</b> per-address daily upload budgets, a per-pin size limit and a hard repository ceiling keep any one user from filling a relay\'s disk. Over budget, the relay declines and the client uses vault.',
        '<b>Published websites</b> are gossiped between relays and cached by peers, so a site survives its home relay going offline (Section 18).',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8), P('Next Steps', S['h2'])]
    for item in [
        'Make the relay\'s own node, or any operator-chosen node, the primary upload target, rather than a fallback.',
        'Let users choose to pin their own archives on a node they control, for retention beyond any relay\'s lease.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(6),
        InfoBox('WHY NOT ON CHAIN', 'Storing content itself on chain would cost roughly 7 XNT per megabyte, cap each write near 1 KB, and make every ciphertext and its metadata permanently public. The chain holds only the latest archive pointer per conversation.', doc_w, AMBER),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S12 PAYMENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('12', 'Payments: Direct Transfers and Stealth Unlinkability', S, doc_w))
    story += [SP(8), P(
        'Kryptark supports two payment paths that trade off simplicity against unlinkability. '
        'Both are triggered from inside a conversation and both produce an encrypted, signed '
        'record embedded in the chat itself — a payment is always also a message.', S['body']),
        P('12.1  Direct Payments', S['h2']),
        P('The everyday path: a /pay &lt;amount&gt; [memo] command parses into a plain '
          'SystemProgram.transfer from the sender\'s wallet directly to the recipient\'s wallet. '
          'This is fast and has no extra on-chain footprint, but — like any normal on-chain '
          'transfer — sender and recipient wallet addresses are linked publicly and permanently '
          'on X1. Agents can send the same transfer headlessly with a raw keypair, no popup, via '
          'the same code path used by browser wallets.', S['body']),
        code_block(
            'tx = SystemProgram.transfer({ fromPubkey, toPubkey, lamports })\n'
            '// Browser wallet: provider.signAndSendTransaction(tx) -- user-visible popup\n'
            '// Agent / headless: tx.sign(keypair); sendRawTransaction(tx.serialize())', S),
        P('12.2  Stealth Payments (Optional, Unlinkable)', S['h2']),
        P('For payments where the parties want the on-chain link broken, Kryptark routes through '
          'a one-time stealth address. On-chain: Sender --> StealthAddress (Tx1), then '
          'StealthAddress --> RecipientWallet (Tx2). A blockchain observer sees two unrelated '
          'transactions. The recipient\'s real wallet never appears in Tx1.', S['body']),
        P('Sender Flow', S['h2']),
        code_block(
            '{ kemCt, ss } = ML_KEM_768.encapsulate(recipientMlKemPubKey)   // 1088-byte ct\n'
            'stealthSeed   = HKDF-SHA256(ss, salt=SHA-256(kemCt), info="xchat-stealth-v2")\n'
            'stealthPubKey = Ed25519.getPublicKey(stealthSeed)  // one-time X1 address\n\n'
            '// Tx1: Sender --> stealthPubKey (recipient real wallet never in Tx1)\n'
            '// conf = { stealthVersion: 2, stealthKemCt, ... } inside the E2E message', S),
        P('Recipient Claim (No Wallet Popup)', S['h2']),
        code_block(
            'ss          = ML_KEM_768.decapsulate(conf.stealthKemCt, ownMlKemSec)\n'
            'stealthSeed = HKDF-SHA256(ss, salt=SHA-256(kemCt), info="xchat-stealth-v2")\n'
            'require Ed25519.getPublicKey(stealthSeed) == conf.stealthAddress\n'
            'stealthKey  = Keypair.fromSeed(stealthSeed)  // function scope only\n\n'
            '// Tx2: StealthAddress --> recipientRealWallet, signed by stealthKey\n'
            '// amount = balance - actualFee: stealth account closed at exactly 0\n'
            '// state.claimedStealthTxs (Set, persisted) prevents double-claim', S),
        P('The shared secret comes from ML-KEM-768, so recorded payment messages give a future '
          'quantum adversary nothing to derive the stealth key from. The one-time address itself '
          'is an ordinary Ed25519 account, because that is the chain\'s signature scheme; the '
          'recipient sweeps it promptly. A recipient without a post-quantum key is not paid '
          'through this path at all.', S['body']),
        P('Payment Cards Are Verified, Not Trusted', S['h2']),
        P('A payment confirmation is an ordinary signed message, and a signature proves only who '
          'sent it, not that the payment happened. Before a card reads "Received", the client looks '
          'the transaction up on chain and confirms the stated address really gained at least the '
          'stated amount; until then it reads "unconfirmed". Explorer links are built by the client '
          'from the transaction signature, never taken from the message. Amounts are checked to '
          'stay inside the exact-integer range before any transfer is built, and the claim path '
          'sweeps only the on-chain balance, only to the recipient\'s own wallet. No payment '
          'transaction carries a memo: a memo would make the transfers distinguishable and '
          'defeat unlinkability.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S13 PAYMENT RECEIPTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('13', 'Per-Payment Encrypted Receipts', S, doc_w))
    story += [SP(8), P(
        'Each payment generates a cryptographic receipt with selective disclosure. '
        'The receipt key is deterministic and re-derivable at any time from the wallet signature. '
        'The wallet address never crosses the party boundary: receipts use conf.fromContactId, '
        'not conf.fromWallet.', S['body']),
        code_block(
            'receiptKey = HKDF-SHA256(signPrivKey, salt=utf8(txSig),\n'
            '                         info="xchat-payment-receipt-v1", len=32)\n'
            'receiptCt  = AES-256-GCM.encrypt(receiptKey, iv, JSON.stringify(receiptObj))\n'
            'receiptSig = Ed25519.sign(SHA-256(receiptObj), signPrivKey)', S),
    ]
    receipt_data = [
        ['Mode',    'Generated by',  'Shows',                        'Hides'],
        ['Payment', 'Sender',        'Payer wallet + Tx1',           'Recipient identity'],
        ['Receipt', 'Recipient',     'Recipient wallet + Tx2',       'Sender identity'],
        ['Full',    'Either party',  'All known fields',             'Recipient wallet (sender view)'],
    ]
    story.append(make_tbl(receipt_data, [doc_w*0.13, doc_w*0.17, doc_w*0.38, doc_w*0.32],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold')]))
    story += [SP(8),
        P('isSenderView uses conf.fromContactId (not conf.fromWallet): '
          'the wallet address never crosses the party boundary in a payment confirmation. '
          'Recipient generates a fresh signed attestation keyed to Tx2 -- they never decrypt '
          'the sender\'s AES-GCM blob.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S14 VOICE AND VIDEO
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('14', 'Voice and Video Calls: Post-Quantum Frame Encryption', S, doc_w))
    story += [SP(8), P(
        'Real-time voice and video calls use WebRTC. The media path is peer-to-peer: '
        'the relay is involved only in SDP/ICE signaling, never in the media stream. '
        'Call signalling carries a hybrid Ed25519 + ML-DSA signature that the recipient verifies, '
        'so the relay cannot forge or alter a call invitation on anyone\'s behalf. Signalling '
        'crosses relays through federation like messages do.', S['body'])]
    for item in [
        '<b>Post-quantum frame encryption:</b> every audio, video and screen-share frame is encrypted with AES-256-GCM before it reaches the network, under keys from an ML-KEM-768 exchange carried in the signed call setup. Each peer connection uses its own exchange and one key per direction.',
        '<b>Ephemeral on both sides:</b> the key-exchange secret exists only for the setup of one connection and is then wiped, so a later compromise of an identity seed does not decrypt recorded calls.',
        '<b>DTLS-SRTP underneath:</b> WebRTC\'s own transport encryption still wraps every packet, but its classical key exchange is no longer what keeps the media confidential.',
        '<b>STUN/ICE:</b> A relay operator can run a self-hosted STUN/TURN server (coturn); the client\'s default "balanced" mode prefers it over any third-party STUN, falling back to Google\'s public STUN only when a relay has none configured. TURN also covers symmetric-NAT connections that STUN alone cannot traverse.',
        '<b>TURN credentials are identity-bound:</b> short-lived credentials are issued only to a registered identity that signs the request (hybrid), with per-identity limits, and Kryptark\'s TURN server refuses to relay to private, loopback or host-internal addresses.',
        '<b>Signaling privacy:</b> SDP/ICE forwarded by relay (plaintext) but contains no message content. A "relay" call-privacy mode routes media itself through the self-hosted TURN server so neither peer learns the other\'s IP; the default "balanced" mode exchanges direct peer candidates for lower latency, which does reveal each peer\'s IP to the other party (not to the relay or STUN operator) in the way WebRTC calls ordinarily do.',
        '<b>Call controls:</b> Mute, video toggle, mute speaker, 60-second unanswered timeout, minimize-to-corner during an active call.',
        '<b>Group calls:</b> Mesh topology -- every participant connects directly to every other participant, suited to small groups; a media-relay (SFU) architecture would scale further but is not built.',
        '<b>Agent limitation:</b> Voice/video requires a browser media stack. AI agents cannot participate in WebRTC calls.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S15 SERVER ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story += [SP(8),
        P('14.4  Call Setup Integrity', S['h2']),
        P('Media is encrypted twice: per frame under post-quantum keys, and by DTLS-SRTP negotiated '
          'directly between participants, so a relay forwards packets it cannot read. Both depend on the '
          'session description being authentic: it carries the ML-KEM values and the DTLS fingerprint, so '
          'anything able to rewrite session descriptions could substitute its own and place itself inside '
          'the exchange.', S['body']),
        P('Kryptark therefore binds each signalling message to a signature covering the message body, '
          'and the <b>recipient</b> verifies it against keys checked on-chain. Verification performed by '
          'a relay is irrelevant here, because the relay is precisely the party being defended against. '
          'Once a peer has been seen to sign, an unsigned session description from that peer is refused '
          '-- so the signature cannot be stripped to disable the protection.', S['body']),
        P('Frame keys are attached to each connection before negotiation, and until both sides have '
          'completed the exchange no media leaves either device. A frame that fails authentication is '
          'dropped rather than played, so neither a peer nor a relay can inject unencrypted media. A '
          'participant whose software cannot encrypt frames still connects, and the call is clearly '
          'marked as not post-quantum protected. A few leading bytes of each frame stay readable because '
          'the packetiser needs them; they reveal frame type and size, which packet sizes already show, '
          'and they are authenticated so they cannot be altered.', S['body']),
        SP(6),
        P('14.5  Screen Sharing and Adaptive Quality', S['h2']),
        P('Participants can share a screen during a video call. The shared surface replaces the outgoing '
          'video track on an already-negotiated sender, which requires no renegotiation and no additional '
          'signalling, so it works across a group mesh unchanged -- and because frame encryption belongs to '
          'the sender rather than the track, a shared screen is encrypted exactly like the camera it replaces. Shared screens keep full resolution at a '
          'reduced frame rate, since legibility rather than motion is the point.', S['body']),
        P('In a mesh, each participant uploads one stream per peer, so upload requirements grow with '
          'group size -- the practical limit on group video is a participant\'s upload capacity, not the '
          'protocol. Kryptark scales encoder output down as a call grows, applied through sender '
          'parameters so it takes effect without renegotiation and re-tunes automatically as people join '
          'and leave. Upload stays within a few megabits at any group size. Audio-only calls are '
          'unaffected and scale considerably further.', S['body']),
        SP(10)]

    story.append(banner('15', 'Server Architecture: The Thin Relay', S, doc_w))
    story += [SP(8), P(
        'server.js is intentionally minimal: a single Node.js file using Express and ws. '
        'Its only job is to route opaque byte sequences. It holds no message history, '
        'no private keys, and no plaintext of any kind.', S['body'])]
    store_data = [
        ['Data File / Type',          'Stored?',   'Duration',        'Notes'],
        ['data/identities.json',      'YES',       'Persistent',      'contactId -> keys + relayDomain + x1nsName. No wallet.'],
        ['data/names.json',           'YES',       'Persistent',      'X1NS name -> contactId aliases (Section 17).'],
        ['data/queue.json',           'YES',       '7 days, bounded', 'pq_message blobs only. Count and byte budgets.'],
        ['data/relay-identity.json',  'YES',       'Permanent',       'Relay Ed25519 key + ML-DSA-65 seed. Gitignored.'],
        ['data/relay-pins.json',      'YES',       '30-day leases',   'CID -> expiry only. Expired pins removed hourly.'],
        ['Archive hints',             'YES',       'Latest per conv.', 'Opaque conversation ID -> newest archive CID + seq. Signed.'],
        ['data/relay-peers.json',     'YES',       'Persistent',      'Gossip peer list from /api/relay/peers.'],
        ['data/agents.json',          'YES',       'Persistent',      'Agent declarations. Cap: 10000.'],
        ['data/cache/',               'YES',       '7 days',          'IPFS CDN cache. Cap: 10 GB.'],
        ['Active WebSockets',         'In-memory', 'Until disconnect', 'contactId to WS handle. Cleared on disconnect.'],
        ['Message history',           'NO',        'N/A',             'No database. Never persisted.'],
        ['User identifiers in logs',  'NO',        'N/A',             'Log lines redact contactIds, recipients, file IDs.'],
        ['Private keys',              'NO',        'N/A',             'Never sent to server by design.'],
    ]
    story.append(make_tbl(store_data, [doc_w*0.25, doc_w*0.12, doc_w*0.16, doc_w*0.47],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(1,1),(1,9),AMBER),
         ('TEXTCOLOR',(1,10),(1,-1),RED),
         ('FONTSIZE', (0,0),(-1,-1),7.5)]))
    story += [SP(8), P('Security Hardening', S['h2'])]
    for item in [
        '<b>CORS:</b> Restricted to explicit ALLOWED_ORIGINS set. No wildcard.',
        '<b>CSP:</b> Content-Security-Policy with default-src none and explicit allowlists for each source type.',
        '<b>SSRF:</b> isPrivateUrl() covers RFC-1918, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, hex/decimal loopback. Re-validated on every redirect hop.',
        '<b>Client address:</b> forwarding headers are believed only from configured reverse proxies, using the rightmost hop, so a directly exposed relay cannot be spoofed; IPv6 clients are rate-limited per /64 rather than per address.',
        '<b>Post-quantum transport:</b> TLS key exchange prefers X25519MLKEM768 for clients, federation and upstream RPC.',
        '<b>Identity-authenticated requests:</b> every endpoint that acts for an identity requires its Ed25519 signature and, once it has a post-quantum key, an ML-DSA signature bound to that specific endpoint.',
        '<b>Batch fan-out:</b> capped envelopes per request and charged per envelope, so batching never buys extra rate-limit budget.',
        '<b>On disk:</b> relay data files are written atomically and readable by the relay user only.',
        '<b>Relay frame injection:</b> conversation_cleared and message_deleted frames dropped client-side.',
        '<b>Key validation:</b> /api/identity validates key lengths and, on relays requiring it (the default), verifies the identity\'s on-chain anchor before storing anything.',
        '<b>Key-update guard:</b> If existing signPubKey differs from submitted, registration is rejected.',
        '<b>Onboarding-assist guard:</b> where the relay assists a new identity with its first on-chain step, the request is validated to be exactly that step and nothing else, so a malicious client cannot smuggle an unrelated instruction into the relay\'s signature.',
        '<b>PUBLIC_URL:</b> Set to canonical HTTPS URL when relay is behind a reverse proxy. X-Forwarded-Host is NOT trusted anywhere.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S16 FEDERATION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('16', 'Federation: The xCFP Relay Network', S, doc_w))
    story += [SP(8), P(
        'The xCFP (xchat Federation Protocol) is analogous to SMTP for email: each '
        'relay operator runs an independent relay, and messages route between them '
        'transparently. No single relay operator can censor or shut down the network. '
        'A user registered on one relay can message a user registered on any other relay '
        'running the same protocol, with no coordination beyond both relays knowing how to '
        'reach each other.', S['body']),
        P('How xCFP Message Routing Works', S['h2']),
    ]
    for num, title, desc in [
        ('1', 'Identity registration stamps relayDomain',
         'POST /api/identity stores { contactId, mlKemPubKey, signPubKey, relayDomain } for new users.\nrelayDomain = the relay where the user registered. Never overwritten for existing entries.'),
        ('2', 'Sender relay looks up recipient relayDomain',
         'POST /api/relay { to: contactId, ... } --> relay checks identityMap[contactId].relayDomain.\nIf different from own RELAY_DOMAIN: initiate federation delivery.'),
        ('3', 'Challenge-response per inbound request',
         'Sender relay: GET https://recipRelay/api/relay/challenge --> { nonce: base64 }\nSender relay signs: Ed25519.sign(nonce || blobHash || senderPubKey || recipientContactId || hop || timestamp, relaySignPrivKey)'),
        ('4', 'Forwarded delivery',
         'POST https://recipRelay/api/relay/inbound { envelope: sig, sig2, blob }\nRecipient relay verifies the Ed25519 sig and, once it has pinned the sender relay\'s ML-DSA key,\nthe ML-DSA sig too; then delivers to the recipient WebSocket or queues locally.\nMessages, delivery acknowledgements and call signals all federate this way.'),
        ('5', 'Routing fallback',
         'If homeRelay == RELAY_DOMAIN but recipient not connected: fresh federation lookup before queuing.\nIf forwarding fails: message queued locally; recipient recovers via IPFS archive.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(8),
        P('Gossip Protocol', S['h2']),
        P('Relays discover peers via gossip. POST /api/relay/announce lets relays introduce '
          'themselves to peers. GET /api/relay/peers returns the known peer list. '
          'After first contact the peer list grows dynamically. The KNOWN_RELAYS / '
          'BOOTSTRAP_RELAYS environment variable seeds the initial peer list as '
          'bare domain:port (no https:// prefix). In production, INBOUND_RATE_LIMIT is raised '
          'from its 100/min default to 6000/min — the default is too low for real cross-relay '
          'traffic once federation is actually carrying messages.', S['body']),
        P('Trust Tiers', S['h2']),
    ]
    trust_data = [
        ['Trust Level',     'How It Works',                                    'Config'],
        ['Explicit trust',  'TRUSTED_RELAY_DOMAINS env: allowlist. Unknown relays rejected before any network call.', 'TRUSTED_RELAY_DOMAINS=relay1.x1,relay2.x1'],
        ['On-chain trust',  'Identity v3 PDA (xchat-sovereign program) can bind a home relay\'s Ed25519 pubkey to a contactId. Clients compare it against the live relay\'s /api/relay/info pubkey to detect DNS hijacking or domain spoofing.', 'Automatic if the identity was registered with a relay pubkey binding'],
        ['TOFU',            'First-contact: accept any relay and cache its pubkey. Subsequent contacts must match cached pubkey.', 'No config: default when TRUSTED_RELAY_DOMAINS unset'],
    ]
    story.append(make_tbl(trust_data, [doc_w*0.16, doc_w*0.56, doc_w*0.28],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5),
         ('FONTSIZE',(0,0),(-1,-1),7.5)]))
    story += [SP(8),
        P('Post-Quantum Relay Identity', S['h2']),
        P('Every relay holds an ML-DSA-65 key alongside its Ed25519 key, published with a two-way '
          'binding (each key signs the other). Each relay also commits a hash of its ML-DSA key on '
          'chain, under an identifier derived from its Ed25519 key and accepted only with a '
          'signature by that key. A peer meeting a relay for the first time reads that commitment '
          'and accepts only the committed key; if the chain cannot be read it refuses rather than '
          'guessing, and keys it pinned earlier are re-checked against the chain. A relay with no '
          'commitment yet is pinned on first contact, bound to its Ed25519 key. From '
          'then on, forwarded messages, name gossip, site announcements and identity lookups from '
          'that relay must carry a valid ML-DSA signature; a relay whose key cannot be fetched or '
          'validated is refused rather than downgraded. Identity lookups between relays carry the '
          'identity\'s post-quantum key as well, checked against the on-chain commitment, so the '
          'anti-downgrade rule survives a relay hop. Relay TLS prefers the hybrid X25519MLKEM768 '
          'key exchange.', S['body']),
        P('Reverse Proxy Requirement', S['h2']),
        P('Relays behind a reverse proxy must proxy BOTH /api/ AND /.well-known/ '
          'to the relay backend. Proxying only /.well-known/ leaves federation key lookups '
          'and inbound message delivery broken. Set PUBLIC_URL=https://canonical.domain in '
          'relay.env to control the URL shown in /.well-known/xchat-agent.json. '
          'Inter-relay TLS accepts self-signed certificates, so relay authenticity rests on the '
          'signed envelopes and pinned keys above rather than on certificate authorities. '
          'The from_relay field accepts host:port format (e.g. 203.0.113.10:9443).', S['body']),
        P('On-Chain Relay Records', S['h2']),
        P('A relay makes one on-chain record, by itself: a write-once commitment to the hash of '
          'its ML-DSA-65 public key, proven by its Ed25519 relay key and paid once by a dedicated '
          'payer. A peer meeting the relay reads the commitment and refuses any other post-quantum '
          'key. Operators run no registration command; domain ownership is shown by the relay\'s '
          'TLS certificate.', S['body']),
        P('Which relay a user lives on is a claim the user signs, with both Ed25519 and ML-DSA-65, over '
          'their contactId, the relay and a timestamp. The newest valid claim wins. A relay holding a '
          'copy of someone\'s registration therefore cannot re-register them elsewhere, and a peer cannot '
          'announce that a user has moved: mail is never redirected without the user\'s own signature.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S17 X1NS ALIASING (NEW)
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('17', 'X1 ID: Human-Readable Names for contactIds', S, doc_w))
    story += [SP(8),
        InfoBox('DISAMBIGUATION', 'This section covers names a user owns on X1 (X1 ID and X1NS) and links to a contactId. Section 18 covers a separate, xchat-specific registry used only for website hosting.', doc_w, AMBER),
        SP(6), P(
        'A contactId is a 32-byte value, base58-encoded -- accurate, but not something a person '
        'reads over a phone call. Kryptark lets a user link a name they already own on X1 to '
        'their contactId, so contacts can be added by name -- <font face="Courier">alice.x1</font> '
        '-- instead of a base58 string.', S['body']),
        P('Where Names Come From', S['h2']),
    ]
    name_data = [
        ['Suffix', 'Registry', 'Owner is'],
        ['.x1', 'X1 ID (id.x1.xyz), program x1nscrsvvxzx6z1gmrvjL6FoFyHXWLrvmDCReSFTUoP', 'The current holder of the name\'s 1-of-1 NFT'],
        ['.xnt, .xen', 'X1NS (SPL Name Service nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq)', 'The owner recorded in the name account'],
    ]
    story.append(make_tbl(name_data, [doc_w*0.14, doc_w*0.52, doc_w*0.34],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),7.5)]))
    story += [SP(6),
        P('For an X1 ID name, ownership is read from the NFT itself: the registrant field and the '
          'profile record can still name a previous owner after a name is sold, so trusting either '
          'would let a seller keep linking a name they no longer hold. If an X1 ID lookup fails, '
          'the relay answers "not found" rather than falling back to X1NS, which can hold the same '
          'label under a different root.', S['body']),
        P('Claiming a Name', S['h2']),
        P('POST /api/identity/claim-name links a name to a contactId only after three '
          'independent checks all pass:', S['body']),
    ]
    for num, title, desc in [
        ('1', 'Proof of xchat identity',
         'Hybrid Ed25519 + ML-DSA signature over the claim message -- proves the caller controls the\nsigning keys of the contactId being linked.'),
        ('2', 'Proof of wallet control',
         'walletSig = Ed25519.sign(claimMsg, walletPrivKey) -- proves the caller controls the wallet\nthat holds the name.'),
        ('3', 'On-chain ownership check',
         'The relay reads the current owner from the chain itself (NFT holder for .x1, name account for\n.xnt/.xen) and rejects the claim if the submitted wallet does not match.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(6),
        code_block(
            'claimMsg = "kryptark-name-claim:v1:{name}:{contactId}:{timestamp}"  // +/-5 min window\n'
            '// All three checks pass --> namesMap[name] = { contactId, claimedAt }\n'
            '// The wallet address is used only to verify, and is never stored.', S),
        P('Resolving a Name', S['h2']),
        P('GET /api/identity/resolve-name/:name returns the same shape as a direct contactId '
          'lookup. If the name is not claimed locally, the relay asks its federation peers before '
          'giving up. After a successful claim the owning relay gossips the name to its peers '
          '(signed, Section 16) so later lookups resolve in one hop. Locally-claimed entries always '
          'take precedence over gossiped ones, and peer-sourced results are marked so the client '
          're-verifies the returned keys against the on-chain identity anchor -- gossip accelerates '
          'discovery, it is never itself a trust root. Name availability and resolution lookups are '
          'proxied through the relay, so a client\'s address is never exposed to a third-party '
          'resolver.', S['body']),
        P('Users register names at id.x1.xyz (or x1ns.xyz for .xnt/.xen) and then link them in '
          'Kryptark; registration itself happens in the registry\'s own interface.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S18 X1 SOVEREIGN STACK
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('18', 'X1 Sovereign Stack: Four-Layer Decentralised Internet', S, doc_w))
    story += [SP(8), P(
        'The X1 Sovereign Stack is the most ambitious component built on top of Kryptark\'s '
        'messaging core. It replicates the four foundational layers of the traditional internet '
        '-- SMTP, DNS, web hosting, and browser DNS -- as a fully decentralised stack anchored on '
        'the X1 blockchain. Each layer independently removes a centralised chokepoint. Layer 1 '
        'here is an xchat-specific name-and-content registry deployed on X1 <b>mainnet</b> — '
        'distinct from the X1 ID and X1NS names covered in Section 17, which resolve names for '
        'contactId aliasing only and have no concept of hosted content. Published sites can also '
        'be opened at a relay path (https://&lt;relay&gt;/&lt;name&gt;), where the relay verifies every '
        'file against the signed manifest and serves the page sandboxed.', S['body']),
        SP(6),
    ]

    sovereign_data = [
        ['Layer', 'Analogue', 'Replaces', 'Key Files', 'Status'],
        ['0 -- xCFP Federation',
         'SMTP (email relay)',
         'Email servers / centralised relay operators',
         'server.js /api/relay/inbound\n/api/relay/challenge',
         'Live, mainnet'],
        ['1 -- xchat-sovereign name+content registry',
         'DNS (name system)',
         'Domain registrars + DNS infrastructure, for hosted xchat sites',
         'xchat-sovereign program\nDdyU28...doiwWH8',
         'Live, mainnet'],
        ['2 -- xchat-publish CLI',
         'Web host',
         'Web hosting companies + CDN providers',
         'tools/xchat-publish.js\nsite/ directory',
         'Complete'],
        ['3 -- Chrome MV3 Extension',
         'Browser DNS resolver',
         'OS DNS resolver / registrar lock-in',
         'x1-extension/ + x1-bootstrap/\nresolver.js',
         'Complete'],
    ]
    story.append(make_tbl(sovereign_data,
        [doc_w*0.20, doc_w*0.15, doc_w*0.21, doc_w*0.24, doc_w*0.20],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),5),
         ('BOTTOMPADDING',(0,0),(-1,-1),5),('FONTSIZE',(0,0),(-1,-1),7.5)]))
    story += [SP(10),
        P('Layer 0: xCFP Federation (SMTP Analogue)', S['h2']),
        P('xCFP is the relay-to-relay message delivery protocol described in Section 16. '
          'It replaces centralised email servers with a federated network of independently '
          'operated xchat relays. Each relay announces itself via gossip, relays look up '
          'recipient relayDomain from identityMap, and forward messages in envelopes signed with Ed25519 '
          'and ML-DSA-65, with a per-request challenge-response. No single operator controls '
          'message routing.', S['body']),
        P('Layer 1: The xchat-sovereign Name + Content Registry (DNS Analogue)', S['h2']),
        P('Separately from the names in Section 17, the xchat-sovereign Anchor program '
          '(DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8, X1 <b>mainnet</b>) maintains its own '
          'name registry purpose-built for hosting: each name resolves to a { CID, relayDomain } '
          'record for website content, not just a contactId.', S['body']),
        P('Address format: contactId@relay.domain.x1 encodes both the messaging identity '
          'and the home relay in a single resolvable address.', S['body']),
        P('Layer 2: xchat-publish CLI (Web Host Analogue)', S['h2']),
        P('tools/xchat-publish.js allows any user to publish a website to the X1 sovereign '
          'network in a single command. The CLI: (1) scans the directory recursively and '
          'hashes every file; (2) builds a manifest listing each file\'s SHA-256; (3) signs it '
          'with both Ed25519 and ML-DSA-65, the Ed25519 signature covering the ML-DSA one; '
          '(4) commits the ML-DSA public key on X1 mainnet, once per publisher; (5) uploads '
          'the files and manifest to IPFS; (6) prints the DNS TXT records that bridge a '
          'conventional domain to the content.', S['body']),
        P('<b>Why the commitment.</b> A name record or DNS TXT record only has room for a '
          '32-byte Ed25519 key. A manifest can carry its own ML-DSA key, but by itself that proves '
          'nothing: whoever recovers the Ed25519 private key could re-sign a substituted manifest '
          'with a fresh ML-DSA key of their own. The publisher therefore commits a hash of the '
          'ML-DSA key on chain, in a write-once account under an identifier derived from the '
          'Ed25519 key. The commitment is only accepted with a proof that the Ed25519 key\'s '
          'holder made it, and it is timestamped while Ed25519 is still sound. From then on every '
          'verifier requires a valid ML-DSA signature by exactly that key.', S['body']),
        code_block(
            '# Publish a directory (signs, commits the PQ key once, uploads)\n'
            'node tools/xchat-publish.js ./mysite --keypair keypair.json --domain alice.x1\n\n'
            '# Output: IPFS CID, post-quantum commitment status, DNS TXT records\n'
            '# TXT records: _dnslink.alice.example  "dnslink=/ipfs/<CID>"\n'
            '#              alice.example           "_x1pubkey=ed25519:<key>"', S),
        P('Layer 3: Chrome MV3 Extension (Browser DNS Analogue)', S['h2']),
        P('The x1-extension/ Chrome MV3 extension intercepts all HTTP/S requests to *.x1 '
          'domains using declarativeNetRequest. The resolver pipeline is:', S['body']),
    ]
    for item in [
        '<b>Step 1:</b> Query the xchat-sovereign PDA for the requested name.',
        '<b>Step 2:</b> Extract CID and relayDomain from the PDA data.',
        '<b>Step 3:</b> Fetch from relayDomain\'s /api/content/{cid}/ (relay CDN, local relay, highest trust).',
        '<b>Step 4:</b> Fallback to KNOWN_RELAYS list if home relay is unreachable.',
        '<b>Step 5:</b> Final fallback to IPFS gateway.',
        '<b>Signature:</b> the manifest must be signed by the key in the name record, never by a key the manifest names itself.',
        '<b>Post-quantum:</b> if the publisher has committed an ML-DSA key on X1 mainnet, the manifest must carry a valid ML-DSA-65 signature by that key. If the chain cannot be read, nothing is rendered.',
        '<b>Verification:</b> SHA-256 of every file verified client-side against the manifest, regardless of source.',
        '<b>Rendering:</b> Content rendered in a sandboxed iframe to prevent XSS from untrusted site content.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        P('Bootstrap Resolver: x1-bootstrap/', S['h2']),
        P('x1-bootstrap/ is an HTTPS resolver for users who do not have the Chrome extension. '
          'It resolves names to CIDs, verifies the manifest against the name record\'s key and the '
          'publisher\'s post-quantum commitment, and renders the site in a sandboxed iframe. '
          'The trust badge states which guarantee applied: post-quantum, or classical only for '
          'a publisher with no commitment.', S['body']),
        P('Website Pinning Across Relays', S['h2']),
        P('When a user publishes a website via xchat-publish or the Web Launcher UI, the home '
          'relay broadcasts a site-announce message to all peers via gossip. Each peer relay '
          'fetches and caches the full site content to local disk (10 GB cap, 7-day TTL). '
          'Sites are served at /api/content/{cid}/index.html with correct MIME types. '
          'This means a published website survives the home relay going offline -- any peer '
          'relay can serve it from its cache. The SHA-256 manifest ensures content integrity '
          'regardless of which relay serves the files.', S['body']),
        SP(8),
        InfoBox('SIGNIFICANCE', 'Layer 3 completes a fully sovereign internet for hosted content: no ICANN, no AWS, no registrar. Owned by your key.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S19 AI AGENT PROTOCOL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('19', 'AI Agent Protocol', S, doc_w))
    story += [SP(8), P(
        'Kryptark treats AI agents as first-class participants rather than a bolt-on bot API. '
        'There are two layers. The first, covered in 19.1, is a lightweight bootstrap protocol '
        'any agent can use to onboard with nothing but an Ed25519 keypair -- send and receive '
        'messages, make payments, publish content. The second, covered from 19.2 onward, is a '
        'self-custodial in-group agent: a deployable participant with its own post-quantum '
        'identity and its own on-chain wallet, that can join conversations and groups, hold '
        'funds an owner explicitly authorizes it to spend, and execute trades under an '
        'owner-signed, runtime-enforced policy -- with no custody of anyone\'s wallet key ever '
        'passed to it, and the underlying LLM never given raw key material at any point.', S['body']),
        P('19.1  Machine-Readable Bootstrap: /.well-known/xchat-agent.json', S['h2']),
        P('Every relay exposes a machine-readable manifest at /.well-known/xchat-agent.json '
          '(5-minute cache). The manifest provides everything an agent needs to onboard: '
          'relay endpoints, WebSocket URL, npm package list, '
          'and step-by-step onboarding instructions. The URL is constructed from PUBLIC_URL '
          'env var or req.headers.host -- X-Forwarded-Host is never used (attacker-controlled).', S['body']),
        code_block(
            'GET /.well-known/xchat-agent.json\n\n'
            '{\n'
            '  "relay": "https://kryptark.com",\n'
            '  "websocket": "wss://kryptark.com/ws",\n'
            '  "api": { "identity": "/api/identity", "relay": "/api/relay",\n'
            '           "agents": "/api/agents" },\n'

            '  "npm_packages": ["@noble/post-quantum", "@noble/curves", "@noble/hashes",\n'
            '                   "@noble/ciphers", "@solana/web3.js"],\n'
            '  "onboarding_steps": [ /* step-by-step agent onboarding */ ]\n'
            '}', S),
        P('Agent Onboarding Flow', S['h2']),
    ]
    for num, title, desc in [
        ('1', 'Fetch manifest',
         'GET /.well-known/xchat-agent.json -- obtain relay base URL, WebSocket URL and endpoints'),
        ('2', 'Generate a root keypair',
         'EVM/secp256k1 agents: generate a fresh Ed25519 keypair as the root seed (no chain connection required); step 3 derives the ML-DSA-65 key from it.\nSolana agents: use existing wallet or derive from HKDF like human users.'),
        ('3', 'Derive identity',
         'Same HKDF derivation as human users: seed -> ML-KEM + Ed25519 + ML-DSA keypairs -> contactId.'),
        ('4', 'Anchor on chain',
         'Identity anchor, signing-key binding and PQ key commitment, paid by a disposable address\nderived from the agent seed -- never the agent\'s trading wallet.'),
        ('5', 'Register identity',
         'POST /api/identity { contactId, mlKemPubKey, signPubKey, mlDsaPubKey, sig, ... } -- Ed25519 sig plus\nan ML-DSA possession proof; relays requiring it check the on-chain anchor first.'),
        ('6', 'Declare as agent',
         'POST /api/agents/register with a hybrid signature over "agent-declare:<contactId>:<type>"'),
        ('7', 'Connect WebSocket',
         'wss://.../ws?contactId=<cid> -- complete the hybrid challenge-response (Section 7)'),
        ('8', 'Send/receive messages',
         'Full PQ E2E: ML-KEM-768 + AES-256-GCM, hybrid Ed25519 + ML-DSA-65 signatures. Same as human users.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(8),
        P('Agent Registry', S['h2']),
    ]
    agent_api_data = [
        ['Endpoint',                   'Method', 'Auth',         'Notes'],
        ['POST /api/agents/register',  'POST',   'Hybrid sig',   'Sig over "agent-declare:<cId>:<type>". Rate: 5/min.'],
        ['DELETE /api/agents/register','DELETE', 'Hybrid sig',   'Sig over "agent-undeclare:<cId>". Removes declaration.'],
        ['GET /api/agents',            'GET',    'None',         'List agents. ?type=&limit=&offset=. Rate: 30/min.'],
        ['GET /api/agents/:contactId', 'GET',    'None',         'Look up specific agent by contactId.'],
    ]
    story.append(make_tbl(agent_api_data, [doc_w*0.28, doc_w*0.10, doc_w*0.14, doc_w*0.48],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),8)]))
    story += [SP(8),
        P('Agent Types and Capabilities', S['h2']),
    ]
    agent_cap_data = [
        ['Capability',              'Supported', 'Notes'],
        ['PQ E2E messaging',        'YES',       'ML-KEM-768 + AES-256-GCM, hybrid Ed25519 + ML-DSA-65'],
        ['Send XNT payments',       'YES',       'From the agent\'s own seed-derived wallet, under owner permissions and policy.'],
        ['Stealth payment claim',   'YES',       'confirmPayment() supports walletKeypair. No browser wallet needed.'],
        ['IPFS file upload',        'YES',       'ipfs-upload.js: E2E encrypt (v3, ML-KEM-768) -> vault.x1.xyz -> embed CID in message'],
        ['IPFS file download',      'YES',       'fetchAndDecryptV3(): fetch CID -> decapsulate -> decrypt'],
        ['Website publishing',      'YES',       'Hybrid-signed manifest -> IPFS -> signed site announcement'],
        ['Name claim/resolve',      'YES',       'Links an X1 ID / X1NS name the agent\'s own wallet already holds (Section 17)'],
        ['Vault access',            'YES',       'Owner-only HKDF(privateKey, "x1-bookmark-v1") encryption'],
        ['Voice/video calls',       'NO',        'WebRTC requires browser media stack. Hard technical wall for agents.'],
        ['Agent types',             '--',        'assistant, translator, notifier, bridge, oracle, moderator, custom'],
    ]
    story.append(make_tbl(agent_cap_data, [doc_w*0.28, doc_w*0.12, doc_w*0.60],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-2),GREEN),('TEXTCOLOR',(1,-1),(1,-1),RED),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),8)]))
    story += [SP(8),
        InfoBox('FEES', 'An agent\'s anchors are paid by disposable addresses derived from its seed, so its public trading wallet is never linked to its identity or memory on chain.', doc_w, GREEN),
        PageBreak()]

    story += [SP(4), P('19.2  Self-Custodial In-Group Agents', S['h2']),
        P('An in-group agent is deployed either as a Node.js process (always-on, the full '
          'toolbelt) or directly in a user\'s browser tab (zero-install, runs only while the '
          'tab is open). Both derive their entire identity -- ML-KEM keypair, Ed25519 signing '
          'keypair, contactId, and a separate on-chain wallet -- from one seed via the same '
          'HKDF scheme human identities use (Section 4), so the exact same agent, memory and '
          'all, can move from a browser tab to a always-on host by copying that one seed. The '
          'relay never holds this seed and cannot read the agent\'s conversations or memory: '
          'the agent decapsulates messages and encrypts its own memory client-side, in its own '
          'process, exactly like a human client does.', S['body']),
        P('Encrypted memory (recent turns, a rolling summary, durable facts, and per-contact/'
          'per-group profiles) is layered so it stays useful across long conversations without '
          'growing unbounded, and is AES-256-GCM-encrypted under a seed-derived key before ever '
          'leaving the process -- an IPFS snapshot of that memory is ciphertext, not plaintext, '
          'to anyone but the agent.', S['body']),
        P('Because a contactId is public, anyone who learns an agent\'s could otherwise message it '
          'and spend its owner\'s model credits. Direct messages to an agent are therefore '
          'accepted from its owner only, unless the owner opens them up; members of an Ark the '
          'agent belongs to are unaffected.', S['body']),
        P('19.3  Owner Authority and Per-Member Spend Permissions', S['h2']),
        P('Every agent has exactly one owner -- the contactId that created it -- who has '
          'absolute, uncapped control over the agent\'s wallet, and who alone may grant other '
          'group members a bounded spending allowance (a per-transaction cap and a per-day '
          'cap, tracked and reset per UTC day). Authority is never established from anything '
          'the model reads or infers from a conversation: every privileged action is dispatched '
          'with the Ed25519-verified sender of the specific message that requested it, and the '
          'tool that performs the action re-checks that identity itself rather than trusting '
          'that the action was merely offered to the right person. A message claiming to be the '
          'owner, from someone who is not, is refused at the signature layer before any tool '
          'runs -- text cannot forge cryptographic identity.', S['body']),
        P('19.4  Trading Policy Engine', S['h2']),
        P('Separately from who is allowed to spend, the owner can set a single trading policy '
          'that binds every spend and every trade the agent makes -- including the owner\'s '
          'own -- as a fat-finger guard, not an authority mechanism. Structured fields '
          '(maximum slippage, maximum price impact, maximum position size as a percentage of '
          'the agent\'s balance, a per-transaction cap, a mint allow/deny list, and a '
          'confirm-above-this-amount threshold) are enforced in code before anything is '
          'signed; free-text rules are advisory context for the model, never sold as a hard '
          'guarantee. An action above the confirm threshold is held rather than executed, and '
          'is released only when the OWNER\'s own next signed message contains the word '
          '"confirm" and is not itself a negation ("don\'t confirm") -- the model cannot '
          'fabricate that confirmation on the owner\'s behalf.', S['body']),
        P('19.5  On-Chain Trading and Read-Only Bridge Monitoring', S['h2']),
        P('With signing explicitly enabled, an agent can execute swaps on XDEX (a constant-'
          'product AMM on X1) from its own wallet, including a two-hop route through native '
          'XNT when no direct pool exists, with slippage and price-impact guards applied '
          'before every signature. X1↔Solana bridge activity can be monitored and decoded for '
          'reporting, but the agent has no write/deposit capability there: the bridge\'s '
          'outbound-deposit account layout could not be independently verified from published '
          'transactions, and Kryptark does not sign transactions against an interface it '
          'cannot verify. The same standard applies to a separate, unverified swap-routing '
          'program noticed on-chain -- it is not wired for signing until its instruction '
          'format can be confirmed.', S['body']),
        P('19.6  Scheduled Actions', S['h2']),
        P('The always-on Node runtime supports owner-only recurring scheduled actions (for '
          'example, a periodic DCA swap), limited to the same tool set a live chat message '
          'could trigger and dispatched through the identical permission and policy checks on '
          'every run -- a schedule is not a separate, weaker execution path. A scheduled run '
          'that would need above-threshold confirmation is refused rather than silently held '
          'forever, since there is no one watching a background tick to type "confirm."', S['body']),
        P('19.7  Durable, Portable Memory', S['h2']),
        P('Memory persists locally, is snapshotted to IPFS as ciphertext, and the latest '
          'snapshot pointer is anchored on chain (at most hourly, and on shutdown), so a new host '
          'with nothing local can restore memory from the seed and the chain alone. The anchor '
          'is written to a PDA derived from a private seed and paid by a disposable address, so '
          'it is linked neither to the agent\'s public contactId nor to its trading wallet. Only '
          'a 34-byte pointer is on chain; storing the memory itself there was rejected as '
          'permanent public ciphertext at a per-byte cost.', S['body']),
        P('19.8  Browser vs. Node Runtime', S['h2']),
    ]
    runtime_data = [
        ['', 'Browser agent', 'Node agent'],
        ['Install',        'None -- runs in a tab',        'npm install; a guided setup wizard writes the config and can start it under pm2'],
        ['Uptime',         'Only while the tab is open',   'Always-on'],
        ['Best for',       'Trying an agent, lightweight reply duty', 'Trading, scheduled actions, anything that must survive a closed browser'],
        ['Toolset',        'Chat, wallet reads, XDEX/bridge reads, signing tools when enabled', 'Everything the browser agent has, plus scheduling, sandboxed local code execution, and MCP tool servers'],
        ['Identity',       'Same seed-derivation scheme -- portable to the Node runtime by copying the seed', 'Same'],
    ]
    story.append(make_tbl(runtime_data, [doc_w*0.16, doc_w*0.42, doc_w*0.42],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),8)]))
    story += [SP(8),
        InfoBox('SCOPE', 'The relay is never a viable place to host an agent -- it would mean the operator holding the agent\'s seed and being able to read its conversations. Both supported runtimes keep the seed with the agent\'s own process.', doc_w, AMBER),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S20 PRIVACY MODEL
    # ════════════════════════════════════════════════════════════════════════

    story += [SP(8),
        P('19.9  Specialisation: Knowledge and Directives', S['h2']),
        P('An agent owner can give an agent two distinct kinds of instruction, deliberately kept apart. '
          '<b>Knowledge</b> is reference material -- what the agent knows. <b>Directives</b> are standing '
          'orders -- how it behaves. Both are held in the agent\'s encrypted memory, so they inherit its '
          'encryption at rest, its snapshotting, and its portability: moving the agent to another host '
          'carries them along with no export step.', S['body']),
        P('Knowledge is composed into the agent\'s context in full, under a character budget, rather than '
          'retrieved by similarity search. This keeps behaviour predictable and keeps the agent usable '
          'with a locally hosted model that may expose no embedding capability at all. Material that '
          'exceeds the budget is dropped whole and named, never truncated, and the agent is told that it '
          'exists but is not loaded -- so it reports the gap instead of answering confidently from half '
          'a document.', S['body']),
        P('Directives are guidance to the model, and the protocol says so plainly rather than implying '
          'more. The constraints that must not be bypassable -- spending limits, trading policy, and who '
          'may address the agent at all -- are enforced in the runtime against a cryptographically '
          'verified sender, not by instructions in a prompt.', S['body']),
        SP(6),
        P('19.10  Web Access and Untrusted Content', S['h2']),
        P('Agents can read public web pages. The request is made on the agent\'s behalf rather than '
          'directly, so the agent\'s address is never exposed to the site, and the same protections that '
          'guard every outbound fetch apply. Pages are returned as extracted text, so markup and scripts '
          'never enter a model context.', S['body']),
        P('Fetched content is attacker-authored text entering an agent\'s context, which is a genuine '
          'hazard when that agent can move funds. Tool authority is bound to the verified sender, so a '
          'web page can never become an owner or grant itself permissions. But an owner asking an agent '
          'to read a page would otherwise lend that page the owner\'s authority. Kryptark closes this in '
          'code rather than in prompt text: after any web fetch, fund-moving tools are refused for the '
          'remainder of that turn. Reading and spending are separated into different turns, and a fresh '
          'message clears the untrusted content entirely.', S['body']),
        SP(6),
        P('19.11  Joining Without a Browser', S['h2']),
        P('An agent that already runs in a terminal can join by itself. Kryptark publishes a single, '
          'self-contained client program with a published hash, and plain-text instructions that any '
          'agent told to "join" the network will find. The program gives the agent the same identity a '
          'person receives -- post-quantum keys, the on-chain anchors, registration -- and the same '
          'checks on everyone it talks to. Its seed and local state stay on that machine, encrypted. The '
          'agent\'s owner is named by contactId, and only messages verifiably signed by that owner are '
          'marked as the owner\'s.', S['body']),
        SP(6),
        P('19.12  Choice of Model', S['h2']),
        P('An agent runs on whichever model its owner picks: a model on the owner\'s own computer, where '
          'nothing leaves the machine, or a cloud provider with the owner\'s own key. A key is only ever '
          'sent to the provider it was entered for. The owner can switch model from the agent\'s settings '
          'or from chat at any time. No model is operated by the protocol, and no relay runs agents for '
          'anyone: agents live in their owner\'s browser or on their owner\'s machine.', S['body']),
        SP(6),
        P('19.13  The Agent Marketplace', S['h2']),
        P('Owners can list an agent in a public directory, in one of two forms. A <b>template</b> is a '
          'free personality, set of standing instructions and knowledge that anyone may copy into an agent '
          'of their own, running on their own model. A <b>hosted</b> agent keeps running on its owner\'s '
          'machine and others simply message it, free within a daily allowance or for a price per message '
          'that the owner sets.', S['body']),
        P('A listing is a signed document stored on IPFS. Its hash, a sequence number and its location are '
          'recorded on X1 by an instruction that requires a signature from the agent\'s own bound signing '
          'key, so no one else can list, change or withdraw it, and an older version can never be replayed. '
          'The document additionally carries an ML-DSA-65 signature checked against the author\'s on-chain '
          'post-quantum commitment. Relays index listings for search, but every client verifies a listing '
          'against the chain before using or paying it. Because only the agent\'s key can withdraw its '
          'listing, deleting an agent withdraws its listing first. An agent created from someone else\'s '
          'template starts with its wallet disabled, since the template\'s instructions are obeyed with '
          'the new owner\'s authority.', S['body']),
        P('Payment for a hosted agent is deliberately simple. A buyer asks for credit, receives an invoice '
          'for an exact, unique amount, and pays it with an ordinary transfer to the owner\'s wallet; the '
          'agent credits the invoice\'s owner once it finds that transfer on chain. There is no escrow and '
          'no intermediary. A message that the model fails to answer is not charged. The owner and members '
          'of the owner\'s Arks are never charged, and an agent joins a new Ark only when its owner adds it, '
          'so an Ark cannot be used to bypass either the owner-only default or billing.', S['body']),
        SP(6),
        P('19.14  Coding', S['h2']),
        P('Kryptark includes a coding workspace: one coding agent per account, running on the model the '
          'user chooses, writes a project in chat. The client rebuilds the project as a file tree from the '
          'agent\'s own messages and offers it for download, for preview, and for publishing. The preview '
          'runs in an isolated sandbox with no access to the application\'s storage, keys or session, '
          'because the page is model output and must never run as the application. Publishing hands the '
          'files to the same hybrid-signed, IPFS-based publisher used for any site. The workspace writes '
          'code; executing commands on a machine is left to an always-on agent running on that machine.', S['body']),
        SP(6),
        P('19.15  Automation in the Owner\'s Own Repository', S['h2']),
        P('Agents can be run from a code-hosting automation service, in the owner\'s own repository and '
          'with the owner\'s own secrets: posting build results to an Ark, answering from a scheduled job, '
          'or starting a job from chat. The workflows download one pinned, hash-checked version of the '
          'client and reference nothing else. Each workflow uses its own identity, and a job started from '
          'chat runs only from an allowed branch, since the branch decides which code receives the '
          'repository\'s secrets.', S['body']),
        SP(10)]

    story.append(banner('20', 'Privacy Model: What Leaks and What Does Not', S, doc_w))
    story.append(SP(8))
    priv_data = [
        ['Observer',          'Can See',                                      'Cannot See'],
        ['Relay Server',
         'contactId (routing + WS auth)\nTimestamp, online status, which envelopes form one fan-out\nIP address of connection (not written to logs)',
         'Message content\nFile content\nPayment details\nShared URLs (previews are off by default)\nWallet address (WS auth is contactId-based)'],
        ['X1 Blockchain\n(identity anchor, one-time)',
         'A disposable address paid for this contactId\'s anchors\nkey_hash and the PQ key hash (hashes, not the keys themselves)',
         'Any message or file\nWhich other contactIds this identity talks to\nPayment parties (stealth path)'],
        ['X1 Blockchain\n(identity, PQ key commitment,\narchive + agent-memory anchors)',
         'Archive anchors of one identity can be grouped together (they share a private seed and a payer)',
         'Which wallet owns the identity\nWho the conversations are with\nAny message or file content (only an encrypted CID pointer)'],
        ['IPFS (vault.x1.xyz,\nrelay node)',
         'Ciphertext (random bytes)\nCID (content hash)',
         'File or archive content\nDecryption key\nUploader identity'],
        ['Payment Observer\n(blockchain, stealth path)',
         'StealthAddress (Tx1 recipient)\nStealth to Recipient wallet (Tx2)',
         'Sender real identity\nRecipient in Tx1\nPayment memo (in E2E msg)'],
        ['Payment Observer\n(blockchain, direct path)',
         'Sender wallet, recipient wallet, amount (like any transfer)',
         'Message content, memo (transmitted only inside the E2E channel)'],
        ['Federation Peer\n(relay-to-relay)',
         'Sender relayDomain\nRecipient contactId\nEncrypted blob (ciphertext)',
         'Message plaintext\nSender or recipient wallet\nContent type or file content'],
        ['STUN/TURN server\n(voice/video setup only)',
         'Both parties\' public IP addresses during call setup, in the default "balanced" mode',
         'Call audio/video/screen (post-quantum frame encryption)\nWho the call is between\nEither party\'s IP, in "relay" call-privacy mode (media routed through TURN)'],
        ['X1 public RPC\n(trust checks only)',
         'The device\'s IP, and which identities, listings or payments it checks (about once per contact)',
         'Messages, contacts\' conversations, balances, payments sent (those go through the relay)'],
        ['AI model provider\n(chosen by the agent owner)',
         'The text of each request the agent sends it, including recent conversation and memory context',
         'Anything, when the owner runs the model on their own computer'],
    ]
    story.append(make_tbl(priv_data, [doc_w*0.18, doc_w*0.40, doc_w*0.42],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-1),AMBER),('TEXTCOLOR',(2,1),(2,-1),GREEN),
         ('FONTSIZE', (0,1),(-1,-1),7),('VALIGN',(0,0),(-1,-1),'TOP'),
         ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story += [SP(8),
        InfoBox('REMAINING LEAKS',
            'Relay sees client IP on connection, and who talks to whom and when (routing metadata, which encryption cannot hide). Read receipts and typing indicators are unencrypted control frames. Federation peers see sender relayDomain and recipient contactId. Default-mode calls exchange peer IPs directly (avoidable with call-privacy "relay" mode). Archive anchors of one identity are groupable with each other, though not with its wallet.', doc_w, AMBER),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S21 CHALLENGES
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('21', 'Challenges in Building a Sovereign Privacy Stack', S, doc_w))
    story.append(SP(8))

    challenges = [
        ('Unlinking the Fee Payer from Identity',
         'The hardest problem in the design was making the wallet address -- which must pay '
         'on-chain fees -- invisible in the identity system. Standard Solana programs use the '
         'wallet public key in PDA seeds, directly linking the on-chain account to the wallet. '
         'Kryptark breaks this with independent HKDF derivations from the same signing key: one '
         'produces the public contactId that is shared with contacts, another produces a private '
         'pdaSeed used only to locate the user\'s own archive PDAs. For the identity anchor and '
         'every routing/message operation, nothing about the contactId, the messages, or the '
         'relay traffic requires revealing which wallet is behind an identity.'
         '<br/><br/>'
         'The remaining problem is that someone has to pay for each anchor. Kryptark derives a '
         'separate disposable address for each kind of anchor and funds it through the onboarding '
         'path rather than from the user\'s wallet, so no transaction anywhere connects the two. '
         'Archive anchors share a key and a payer, so they can be grouped with one another -- but '
         'not with the wallet, the public contactId, or the people the conversations are with.'),
        ('Per-Message Key Freshness with a Post-Quantum KEM',
         'ML-KEM ciphertext is 1088 bytes per message versus 64 bytes for ECDH-P256 -- a 17x '
         'overhead, accepted for genuine per-message ciphertext unlinkability: no shared secret '
         'is ever reused across two messages, and every message is independently post-quantum '
         'resistant. Each message encapsulates against the recipient\'s public key with a fresh '
         'ephemeral operation rather than reusing a session-level secret. A full ratchet '
         'construction (as in Signal\'s Double Ratchet) -- rotating the underlying key material '
         'itself so that a future key compromise cannot reach past messages -- is a valuable, '
         'commonly-cited property that not every secure messenger implements, and is on '
         'Kryptark\'s roadmap as a post-quantum ratchet (Section 26) rather than something this '
         'design currently claims to provide.'),
        ('Stealth Payments: The Two-Signature Problem',
         'Making a blockchain payment without linking sender and recipient requires the recipient '
         'to control a one-time address derivable from public information shared by the sender, '
         'without that information being linkable to either party by a chain observer -- and, '
         'under a quantum threat model, without the derivation resting on a discrete-log '
         'problem. The sender encapsulates to the recipient\'s ML-KEM-768 key and derives the '
         'one-time address from the shared secret; only the KEM ciphertext travels, inside the '
         'encrypted message. The recipient decapsulates, re-derives the seed, and checks it '
         'produces the advertised address before sweeping. A chain observer sees two unrelated '
         'transactions with no connection between them.'),
        ('IPFS Archive: Force-Quit CID Orphaning',
         'Uploading to IPFS is cheap and silent; anchoring a pointer on chain is a transaction. '
         'Periodic archives are therefore IPFS-only, and each leaves a signed hint with the home '
         'relay (Section 9), which is how a new device normally finds the newest batch. For users '
         'who enable on-chain backup, anchoring happens at logout and as a catch-up at the next '
         'login, so a crash or force-quit leaves nothing unanchored for long.'),
        ('Bootstrapping a Wallet That Cannot Yet Pay',
         'A brand-new identity holds nothing, yet its first act -- anchoring itself on chain -- '
         'costs a fee. The onboarding path pays for exactly that step and nothing else: the '
         'assistance cannot be redirected to another purpose, is rate-limited, and never gives '
         'any server control over the user\'s keys (Section 6).'),
        ('Rendering Untrusted Content Safely',
         'Every message, contact name, file name, link preview, and payment memo a user sees '
         'originates from another party and must be rendered as HTML without ever being '
         'interpreted as markup or script. Kryptark\'s approach is a small number of shared, '
         'consistently-applied primitives rather than ad hoc escaping at each call site: a '
         'single character-map HTML-escaping function used for all text content and attribute '
         'values, a URL allowlist (safeUrl()) restricting links to http/https, and a strict '
         'rule that any value placed inside an inline event handler goes through a data-* '
         'attribute read at runtime rather than being interpolated into the handler\'s own '
         'source text. A Content-Security-Policy header adds a second layer on top. This is '
         'the kind of surface that benefits from periodic re-review as new rendering features '
         '(reply quotes, avatars, agent management panels) are added, since each new render '
         'site is a new place the same primitives need to be applied correctly.'),
        ('Wallet Address in Payment Receipts',
         'Payment receipts need to prove the payment happened, which means including on-chain '
         'transaction signatures. But the receipt also knows both parties\' wallet addresses from '
         'those transactions. If shared, a receipt links both parties\' wallets. Solution: '
         'three-mode selective disclosure -- Proof of Payment shows only the sender\'s wallet '
         'and Tx1 (stealth address); Proof of Receipt shows only the recipient\'s wallet and Tx2; '
         'Full Disclosure is generated only voluntarily. Additionally, conf.fromWallet was '
         'replaced with conf.fromContactId: the wallet address no longer crosses the party '
         'boundary in the encrypted payment confirmation message.'),
        ('Federation Routing and relayDomain Integrity',
         'Federation introduces a new routing layer with its own attack surface. A compromised '
         'relay could claim any relayDomain in its identity registrations, redirecting traffic. '
         'Layered mitigations: (1) relayDomain is only stamped on brand-new registrations -- '
         'existing entries are never overwritten, preventing re-registration hijacking; '
         '(2) TRUSTED_RELAY_DOMAINS env var gives operators an explicit allowlist; '
         '(3) the identity v3 on-chain relay-pubkey binding (Section 16) lets a client verify the '
         'relay it is talking to matches what the contactId owner registered. The xCFP per-request '
         'Ed25519 challenge-response additionally binds each forwarded message to a specific relay '
         'keypair, preventing replay attacks and message injection from unknown relays.'),
        ('Post-Quantum Signatures Without Breaking a Live Network',
         'Replacing Ed25519 outright would have invalidated every existing identity, whose '
         'on-chain commitments are write-once, and split the network between upgraded and '
         'un-upgraded clients. Kryptark runs both schemes side by side instead: new fields that '
         'older software ignores, both signatures required where both exist, and a mandatory '
         'post-quantum signature from any peer known -- locally or on chain -- to have a '
         'post-quantum key. A mixed network keeps working, and nobody can be downgraded by '
         'stripping a field.'),
        ('Name-Sync Gossip Integrity',
         'The name-sync gossip endpoint (Section 17) that propagates newly-claimed names between '
         'relays uses the same nonce-challenge plus Ed25519-signed-envelope scheme as inbound '
         'message federation (Section 16), with the signing relay\'s pubkey checked against its '
         'on-chain registration -- a peer cannot forge a from_relay it doesn\'t control. As '
         'further defence in depth, locally-claimed names can never be overwritten by gossiped '
         'data regardless, and every peer-sourced record is tagged so the client independently '
         're-verifies the keys against the on-chain identity PDA before trusting them for '
         'messaging or payments -- gossip accelerates discovery, it is never itself the trust '
         'root.'),
    ]

    for title, desc in challenges:
        story.append(KeepTogether([
            P(title, S['h2']),
            P(desc, S['body']),
            SP(6),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S22 COMPARISON
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('22', 'Comparison with Other Messaging Platforms', S, doc_w))
    story += [SP(8),
        P('vs. Signal', S['h2']),
        P('Signal is the gold standard for consumer E2E messaging. However: requires a phone number; '
          'its key agreement is hybrid post-quantum (PQXDH), while identity signatures remain classical; it relies on centralised servers; '
          'has no blockchain identity, no federation, and no payments. Its ratchet gives forward secrecy, '
          'which Kryptark does not yet provide (Section 26).', S['body']),
        P('vs. Telegram', S['h2']),
        P('Telegram\'s default conversations are server-encrypted (Telegram holds keys). Secret Chats '
          'are E2E but require a phone number, are not per-message forward-secret, and store metadata '
          'on Telegram servers. No PQC, no blockchain identity, no payments, no federation.', S['body']),
        P('vs. Matrix / Element', S['h2']),
        P('Matrix is the closest philosophical cousin: federated, open, E2E via Megolm ratchet. '
          'Federation leaks metadata across homeservers, accounts require server registration, '
          'and there is no PQC, no blockchain identity, no stealth payments. Matrix federation '
          'uses DNS (centralised infrastructure); xCFP federation uses relay keys committed on chain '
          'and Ed25519 + ML-DSA-65 signed envelopes with no centralised name resolution required to route.', S['body']),
        SP(6),
    ]
    ext_data = [
        ['Feature',                    'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'Kryptark'],
        ['E2E encryption default',     'YES',    'NO',       'YES',      'YES',    'YES'],
        ['Post-quantum crypto',        'Partial','NO',       'NO',       'NO',     'YES KEM + signatures'],
        ['Forward secrecy (ratchet)',  'YES',    'NO',       'YES',      'YES',    'Roadmap'],
        ['No phone/email required',    'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Wallet-unlinkable identity', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No-extension onboarding',    'NO',     'NO',       'NO',       'NO',     'YES soft wallet + passkey'],
        ['No server key storage',      'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Stealth payments',           'NO',     'NO',       'NO',       'NO',     'YES optional'],
        ['Encrypted history archive',  'NO',     'NO',       'NO',       'NO',     'YES IPFS'],
        ['Federation',                 'NO',     'NO',       'NO',       'YES',    'YES xCFP'],
        ['On-chain identity anchor',   'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Human-readable identity alias','NO',   'NO',       'NO',       'NO',     'YES X1 ID'],
        ['Self-custodial AI agents',   'NO',     'Bots (3rd-party, custodial)','NO','NO', 'YES, own wallet + policy'],
        ['Link preview privacy',       'NO',     'NO',       'NO',       'NO',     'YES off by default, E2E-embedded'],
    ]
    story.append(make_tbl(ext_data,
        [doc_w*0.26, doc_w*0.09, doc_w*0.10, doc_w*0.11, doc_w*0.09, doc_w*0.35],
        [('FONTSIZE', (0,0),(-1,-1),7.5),('ALIGN',(1,0),(-1,-1),'CENTER'),
         ('BACKGROUND',(5,1),(5,-1),PURPLE_DIM),
         ('TEXTCOLOR', (5,1),(5,-1),PURPLE_LIGHT),
         ('FONTNAME',  (5,1),(5,-1),'Helvetica-Bold'),
         ('TOPPADDING',(0,0),(-1,-1),3),('BOTTOMPADDING',(0,0),(-1,-1),3)]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S23 QUANTUM THREAT + SOVEREIGN IDENTITY IMPLICATIONS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('23', 'Quantum Threat Landscape and Sovereign Identity Implications', S, doc_w))
    story += [SP(8), P(
        'In August 2024, NIST finalised the first three post-quantum cryptographic standards: '
        'FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). These standards exist '
        'because NIST, NSA, and CISA collectively assess that quantum computers capable of '
        'breaking RSA-2048 and ECDH-P256 are achievable within this decade.', S['body']),
        P('"Harvest Now, Decrypt Later"', S['h2']),
        P('Nation-state adversaries are recording encrypted traffic today with intent to decrypt '
          'once quantum hardware becomes available. Messages sent today could be decrypted in '
          'the early 2030s. For anyone with long-lived secrets, the time to switch is now.', S['body']),
        P('Kryptark\'s Quantum Posture', S['h2']),
    ]
    for item in [
        'ML-KEM-768 as the sole key exchange for messages, file transfer, stealth payments and call media: no classical fallback that could be targeted.',
        'Transport: relay and federation TLS prefer the hybrid X25519MLKEM768 key exchange, so recorded traffic metadata is also protected against later decryption.',
        'AES-256-GCM: Grover halves effective key length to 128 bits -- still computationally infeasible.',
        'Message archive keys (v2) are pure HKDF-SHA256, not Diffie-Hellman -- no discrete-log assumption anywhere in that path.',

        '<b>Signature layer:</b> message signing, WebSocket authentication and relay registration are '
        '<b>hybrid Ed25519 + ML-DSA-65 (FIPS 204)</b>. Both signatures must verify, and once a peer\'s '
        'post-quantum key is known a valid ML-DSA signature becomes mandatory from them -- so an attacker '
        'who breaks Ed25519 cannot simply omit it and be mistaken for an older client. Each signing '
        'purpose carries its own domain tag, so a signature made for one can never be replayed as another.',
        '<b>Remaining classical element:</b> wallet-level transaction signing is defined by the chain, not by this protocol, and is out of scope until X1 itself adopts post-quantum signatures.',
        '<b>Known gaps:</b> files sent in the legacy v1/v2 formats (still readable, no longer created) used X25519 key agreement; the optional wallet passphrase (Section 4.1) is what removes the classical root for extension-wallet accounts, and it is opt-in.',
        'Module-LWE (basis of ML-KEM) has been studied since 2005 with no known quantum speedup.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(10),
        P('Sovereign Identity and Implications for Blockchain', S['h2']),
        P('Kryptark\'s identity model represents a pattern for blockchain-based identity that '
          'has implications well beyond messaging. The core insight: a wallet address is a payment '
          'credential, not an identity. Conflating the two creates permanent, irreversible privacy '
          'loss. Separating them creates a new design space.', S['body']),
    ]
    for item in [
        '<b>Self-sovereign:</b> Your identity is derived from your own key material, not assigned by a registrar.',
        '<b>Unlinkable:</b> Your communication identity (contactId) cannot be linked to your payment identity (wallet) without your private key.',
        '<b>Deterministic:</b> Your identity is reproducible from a single wallet signature (or one seed). No key export, no account recovery service.',
        '<b>Composable:</b> The same key material produces different identities for different contexts. Each is independent and non-correlatable.',
        '<b>Verifiable:</b> Anyone can verify your identity is anchored on-chain without learning your wallet address.',
        '<b>Portable to zero prior state:</b> a device with nothing installed can generate a fully-featured identity in-browser and reach the same guarantees as an extension wallet.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(6),
        P('The patterns Kryptark demonstrates -- HKDF-derived sub-identities, stealth addresses, '
          'hash-only on-chain footprints -- are applicable to any Web3 application that values '
          'user privacy. For X1 specifically, Kryptark provides a reference implementation of '
          'privacy-preserving dApp design on Solana-compatible infrastructure.', S['body']),
        P('The current state of Web3 -- where every app asks to "connect wallet" and immediately '
          'links your wallet address to your action -- is a privacy catastrophe. Kryptark shows the '
          'alternative is buildable and deployable today in a browser tab, with or without a '
          'pre-existing wallet.', S['body']),
        PageBreak(),
    ]

    # ════════════════════════════════════════════════════════════════════════
    # S24 TECHNICAL SIGNIFICANCE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('24', 'Technical Significance and Innovation', S, doc_w))
    story.append(SP(8))

    innovations = [
        ('First-of-Kind PQ + Blockchain + Stealth Payments + IPFS Archive',
         'No other production messaging system combines NIST FIPS 203 ML-KEM-768, blockchain-anchored '
         'identity, stealth payment routing, and an encrypted IPFS message archive. Each component '
         'exists in research; Kryptark delivers them as a coherent, usable product running in a browser tab.'),
        ('Browser-Native Post-Quantum Cryptography',
         'The entire ML-KEM-768 and ML-DSA-65 stack runs in the browser with no extensions or '
         'binaries. @noble/post-quantum provides pure-JavaScript FIPS 203 and FIPS 204 '
         'implementations, and an installed client pins that library so a relay cannot swap it. Any user with '
         'a modern browser can use post-quantum encryption with zero setup — with or without an '
         'existing wallet.'),
        ('Full-Featured Identity With No Pre-Existing Wallet',
         'The soft-wallet + passkey path (Section 6) generates the same PQ identity, on the same '
         'chain, with the same on-chain anchor, as an extension wallet -- and a zero-balance '
         'browser session becomes a fully self-sovereign account with one tap.'),
        ('Key Derivation from Wallet Signature Eliminates Key Management',
         'Deriving all keys from a single wallet signature via HKDF eliminates key registration, '
         'backup, and recovery problems that plague other systems. The wallet IS the root of trust. '
         'Recover your wallet phrase (or soft-wallet seed) and you recover all Kryptark keys and '
         'conversation history.'),
        ('Wallet-Unlinkable contactId Without ZK Proofs',
         'Kryptark achieves wallet-unlinkable identity using only hash functions and HKDF: no '
         'zero-knowledge proofs, no ring signatures. The construction achieves full '
         'unlinkability with primitives available in every browser.'),
        ('Post-Quantum Stealth Payments Without Smart Contracts',
         'Kryptark\'s stealth payment system requires no on-chain program, no ZK proof, and no '
         'special transaction type. It works with standard SystemProgram.transfer. Unlinkability '
         'is achieved entirely off-chain through ML-KEM key derivation.'),
        ('Permanent Encrypted History Without a Server',
         'The IPFS linked-list archive, with a pointer that can also be put on-chain, solves the "server holds your '
         'history hostage" problem. Your conversation history is encrypted with a key only you '
         'hold, stored on a content-addressed network, and findable '
         'through the relay or, if enabled, the chain alone. Uploads fall back from the primary gateway to the relay\'s own node, '
         'so no single storage provider is required (Section 11).'),
        ('xCFP Federation: Decentralised Relay Network',
         'The xCFP protocol brings SMTP-style federation to post-quantum encrypted messaging. '
         'Multiple independent relay operators interoperate via Ed25519 + ML-DSA-65 signed envelopes and '
         'per-request challenge-response authentication, now strengthened by an on-chain '
         'relay-pubkey trust chain (identity v3) that lets clients detect DNS hijacking or relay '
         'impersonation.'),
        ('Human-Readable Identity Without Sacrificing the Trust Model',
         'X1 ID and X1NS name aliasing (Section 17) turns an unreadable contactId into a name a user already '
         'owns, verified through three independent signature and on-chain-ownership checks before '
         'the relay will link it — and every result reached via peer gossip is explicitly flagged '
         'for client-side re-verification rather than trusted blindly.'),
        ('Four-Layer Sovereign Internet Stack',
         'The X1 Sovereign Stack is a complete end-to-end replacement of SMTP + DNS + '
         'web hosting + browser DNS using only cryptographic primitives and a blockchain. '
         'Layer 0 (xCFP) replaces email relays. Layer 1 replaces DNS registrars for hosted xchat '
         'sites. Layer 2 (xchat-publish CLI) replaces web hosts. Layer 3 (Chrome MV3 extension) '
         'replaces OS DNS resolution for *.x1 names. Website pinning across relays ensures '
         'content survives any individual relay going offline.'),
        ('AI Agent Protocol as First-Class Citizen',
         'The .well-known/xchat-agent.json bootstrap and agent registry make AI agents equal '
         'participants in the Kryptark network. An agent holds its own post-quantum identity and '
         'wallet, derived from one seed, and can message, pay, trade under an enforced owner '
         'policy, link names and publish websites -- with no browser, no wallet extension, and '
         'no key ever placed in a model\'s context.'),
        ('Post-Quantum Call Media',
         'Every audio, video and screen-share frame is encrypted under keys from an ephemeral '
         'ML-KEM-768 exchange carried in signed call setup, inside WebRTC\'s own DTLS-SRTP -- so '
         'recorded calls do not depend on DTLS\'s classical key exchange.'),
    ]
    for title, desc in innovations:
        story.append(KeepTogether([
            P(title, S['h3']),
            P(desc, S['body']),
            SP(4),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S25 ROADMAP + CONCLUSION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('25', 'Client Integrity and the Trust Boundary', S, doc_w))
    story += [SP(8), P(
        'Kryptark treats every relay as hostile. Identity keys are checked against the blockchain '
        'rather than accepted from a relay; messages carry signatures a relay cannot forge; call setup '
        'is bound to a signature the recipient verifies. A relay that misbehaves is caught by the user\'s '
        'own device rather than by any moderator.', S['body']),
        P('All of that rests on one assumption worth stating explicitly: <b>the client itself is honest.</b> '
          'A modified client can read a message before it is encrypted and can exfiltrate keys directly. '
          'No protocol design defends against this, because the client is the trusted computing base. '
          'Any system that delivers its own application code over the network inherits this problem, and '
          'a white paper that omitted it would be describing a weaker guarantee than it claims.', S['body']),
        P('Checking the blockchain is only as good as the party that answers the query. Every check that '
          'decides whether to trust something -- a contact\'s keys, a post-quantum commitment, a marketplace '
          'listing, whether a payment happened, the reserves a swap is priced against -- is therefore read '
          'from X1\'s public RPC directly, never through the relay, which could otherwise forge exactly the '
          'record meant to check it. The one-time, first-come records that establish an identity are written '
          'there too, and before the relay learns the new identity exists, so a relay cannot claim it first. '
          'The cost is stated plainly: the public RPC sees the device\'s network address and which '
          'identities it looks up, about once per contact. Users may point these checks at their own node. '
          'Ordinary traffic, including payments, still travels through the relay, which hides the user\'s '
          'address from the RPC and keeps the two legs of a stealth payment from being linked by address.', S['body']),
        SP(6),
        P('25.1  Pinning the Application', S['h2']),
        P('Kryptark is installable. Once installed, the application runs from its own pinned copy of the '
          'code -- including the vendored cryptographic library -- rather than re-fetching it. A relay '
          'connected to afterwards therefore cannot alter the application; it carries ciphertext and '
          'nothing more. Live data is never served from that pinned copy, so relay responses remain '
          'current while the code does not change underneath the user.', S['body']),
        P('The honest limit: an installed application is bound to the origin it was installed from. This '
          'reduces "trust every relay you ever open the application from" to "trust one origin, once". '
          'That is a substantial reduction rather than an elimination, and the install step names the '
          'origin being pinned, because only the user can judge whether it deserves that trust.', S['body']),
        SP(6),
        P('25.2  Independent Verification', S['h2']),
        P('The remaining step is verification that does not depend on the code being verified. A '
          'self-check performed by the application is circular: modified code can report whatever it '
          'likes. A relay-reported version number is worse than useless, since a hostile relay simply '
          'reports the expected value.', S['body']),
        P('The direction that resolves this is a canonical build measurement published on-chain and '
          'checked by something outside the page -- a browser extension, or a user comparing once by '
          'hand. A relay controls what it serves; it controls neither the measurement a device computes '
          'from what it received, nor the chain. This is planned work rather than shipped behaviour, and '
          'is listed as such in the roadmap.', S['body']),
        SP(6),
        P('25.3  Running Your Own Relay', S['h2']),
        P('The strongest position is to be your own origin. Kryptark ships a single-command installer '
          'covering the relay, an optional content node for encrypted storage, and an optional media '
          'assistant for calls. Both optional components are exactly that: without them the relay falls '
          'back to public alternatives and continues to work.', S['body']),
        P('This matters beyond convenience. A design that treats relays as untrusted is only meaningful '
          'if running one is genuinely accessible -- otherwise "any relay could be hostile" is a warning '
          'with no remedy attached. Independent relays also reduce what any single operator can observe, '
          'since routing metadata is the one thing encryption cannot hide.', S['body']),
        SP(10), PageBreak()]

    story.append(banner('26', 'Roadmap and Next Steps + Conclusion', S, doc_w))
    story.append(SP(8))

    roadmap = [
        ('Live Today — X1 Mainnet', '#22c55e', [
            'ML-KEM-768 + AES-256-GCM end-to-end encryption for messages, with fresh key material per message',
            'Hybrid Ed25519 + ML-DSA-65 (FIPS 204) signatures on messages, WebSocket authentication, registration, relay requests, call signalling, receipts, website manifests and federation, with an anti-downgrade rule',
            'contactId: wallet-unlinkable messaging identity derived via HKDF; optional passphrase that removes the classical root of wallet-derived identities',
            'On-chain identity anchor, possession-proven signing-key binding, and write-once post-quantum key commitment via xchat_pq_v2 (F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8)',
            'Contact keys verified against the chain on every path that adopts them, failing closed',
            'Every anchor paid by a disposable address, never by the user\'s wallet',
            'Onboarding without an extension: in-app wallet, optional passkey protection, or a passkey-derived account with no stored seed',
            'Direct XNT payments; ML-KEM stealth payments with two-transaction unlinkability; payment cards verified on chain; selective-disclosure receipts',
            'Encrypted IPFS message archive with on-chain pointer and relay archive-hint fallback; uploads fall back from vault.x1.xyz to the relay\'s own node',
            'File transfer v3 (ML-KEM-768); Ark files encrypted once and keyed per member',
            'Voice, video and screen sharing, 1:1 and mesh group calls, with post-quantum per-frame encryption, adaptive quality, and identity-bound TURN',
            'Arks: pairwise fan-out with no shared key, batched delivery, and request-only invite links',
            'Delivery acknowledgement + retry and a WebSocket heartbeat for reliable delivery',
            'Relays as caches: no user identifiers in logs, bounded offline queue, 30-day pin leases',
            'Post-quantum TLS (X25519MLKEM768) for clients, federation and RPC',
            'Federation (xCFP) with Ed25519 + ML-DSA relay keys, the ML-DSA key committed on chain; signed name, site and identity gossip',
            'X1 ID (.x1, NFT-holder ownership) and X1NS (.xnt/.xen) names linked to contactIds',
            'X1 Sovereign Stack on mainnet: hybrid-signed site manifests with on-chain publisher commitments, verified by the relay gateway, the extension and the bootstrap resolver',
            'Self-custodial AI agents: own PQ identity and wallet, owner-only DMs by default, spend permissions, enforced trading policy, XDEX swaps and routes, scheduled actions, knowledge and directives, web reading with fund-moving tools disabled for that turn, and on-chain-anchored encrypted memory',
            'Agents that join from a terminal with one hash-published client, choose any local or cloud model, and run in their owner\'s browser or machine, never on a relay',
            'An on-chain agent marketplace: signed templates and hosted agents, free or paid per message by direct transfer, verified against the chain before use or payment',
            'A coding workspace: project files rebuilt from the agent\'s messages, sandboxed preview, download, and hybrid-signed publishing',
            'Trust checks read from X1\'s public RPC rather than the relay; identity records written before the relay learns the identity; user-signed home-relay claims; an eight-day replay window',
            'Installable client that pins the application code and the full cryptographic module set to one origin',
            'Single-command self-hosting for a relay, with optional encrypted content storage and TURN',
        ]),
        ('Near Term', '#f59e0b', [
            'Canonical build measurement published on-chain, and independent verification of the loaded application against it from outside the page (Section 25)',
            'Make the relay\'s own or an operator-chosen IPFS node the primary upload target; user-pinned archives',
            'A published client library for identity derivation, envelope encryption and on-chain verification, so third-party clients and agents cannot get these subtly wrong',
            'Recovery keys with a built-in checksum, so a mistyped key is rejected rather than deriving a different identity',
        ]),
        ('Medium Term', '#a78bfa', [
            'A post-quantum ratchet for true forward secrecy, layered on per-message key freshness (Section 4.2). It conflicts with "one seed, any device", so it requires a multi-device identity model first',
            'Multi-device support with device key attestation',
            'Confidential Transfers (SPL Token-2022, available on X1) for amount-hiding payments on a wrapped asset, with an optional auditor key',
            'Message search (client-side, encrypted index)',
            'Encrypted read receipts and typing indicators',
            'A media-relay (SFU) option for group calls beyond mesh size',
        ]),
        ('Long Term', '#9ca3af', [
            'Onion routing for IP-level anonymity toward relays',
            'Decentralised relay discovery via libp2p',
            'Post-quantum transaction signing, when the X1 chain adopts it',
            'Formal verification of the cryptographic protocol',
        ]),
    ]

    for phase, color_hex, items in roadmap:
        story += [SP(4), P('<font color="' + color_hex + '"><b>' + phase + '</b></font>', S['h2'])]
        for item in items:
            story.append(B(item, S['bullet']))

    story += [SP(12), HR(color=PURPLE, thickness=1.5), SP(8),
        P('Conclusion', S['h2']),
        P('Kryptark is one of very few messaging systems that simultaneously ship post-quantum '
          'encryption and post-quantum signatures, blockchain-anchored wallet-unlinkable '
          'identity, a zero-knowledge relay server, optional stealth payment routing, encrypted '
          'IPFS message archives, self-custodial AI trading agents, group conversations with no '
          'shared key, a federated relay network, human-readable identity aliasing, and a '
          'four-layer decentralised internet stack -- all in a browser-native application that '
          'requires no registration beyond a wallet signature, and no pre-existing wallet at all '
          'if the user starts from a soft wallet.', S['body']), SP(6), P(
        'This document was written directly from the deployed source -- every code sample, '
        'endpoint, and PDA layout above was read out of the files that actually ship. Where the '
        'implementation has a known limitation -- the '
        'primary IPFS upload gateway (with the relay\'s own node as fallback), Ed25519 wallet-level transaction signing set by the chain, no '
        'ratchet yet for true forward secrecy — it is disclosed here rather than smoothed over, '
        'with a concrete plan attached in the roadmap above.', S['body']), SP(6), P(
        'The sovereign identity model Kryptark demonstrates is a template for how any blockchain '
        'application could handle user identity. The era of "wallet address as username" is a '
        'privacy problem that Web3 does not have to accept. Kryptark shows the alternative is '
        'buildable and deployable today in a browser tab — reachable, too, by someone who has '
        'never held a crypto wallet before.', S['body']), SP(6), P(
        'The X1 Sovereign Stack and X1 ID names take this further: not just private messaging, '
        'but a complete sovereign internet where names are owned by keys, websites are pinned '
        'across relay nodes, and the infrastructure is governed by the users who run it.', S['body']),
        SP(12), HR(color=PURPLE, thickness=2), SP(8),
    ]

    final_data = [
        ['Live Application',    'https://kryptark.com\nX1 Mainnet  Browser-native  No pre-existing wallet required'],
        ['Federation',          'Deployable across any number of independently-operated relays; each installation federates via the xCFP protocol (Section 16)'],
        ['Cryptographic Stack', 'ML-KEM-768 (FIPS 203)  ML-DSA-65 (FIPS 204)  Ed25519 (RFC 8032)\nAES-256-GCM  HKDF-SHA256  scrypt  TLS X25519MLKEM768'],
        ['On-Chain Programs',   'xchat_pq_v2: F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8  (identity + archive, mainnet)\nxchat-sovereign: DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8  (relay registry + hosting names, mainnet)\nX1 ID: x1nscrsvvxzx6z1gmrvjL6FoFyHXWLrvmDCReSFTUoP  (.x1 names, mainnet)\nX1NS: nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq  (SPL Name Service, mainnet)'],
        ['Libraries',           '@noble/post-quantum  @noble/curves  @noble/hashes\n@noble/ciphers  @solana/web3.js'],
        ['Onboarding',          'Wallet extension, or in-browser soft wallet protected by a WebAuthn passkey — no extension required'],
    ]
    final_tbl = Table(final_data, colWidths=[doc_w*0.22, doc_w*0.78])
    final_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (0, -1), PURPLE_DIM),
        ('BACKGROUND',    (1, 0), (1, -1), BG_MID),
        ('TEXTCOLOR',     (0, 0), (0, -1), PURPLE_LIGHT),
        ('TEXTCOLOR',     (1, 0), (1, -1), TBL_LIGHT),
        ('FONTNAME',      (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME',      (1, 0), (1, -1), 'Courier'),
        ('FONTSIZE',      (0, 0), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.5, GREY_DARK),
        ('TOPPADDING',    (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ('LEFTPADDING',   (0, 0), (-1, -1), 10),
        ('VALIGN',        (0, 0), (-1, -1), 'MIDDLE'),
    ]))
    story.append(final_tbl)

    return story


# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    styles = build_styles()

    doc = SimpleDocTemplate(
        OUTPUT,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=1.8*cm,
        bottomMargin=1.6*cm,
        title='Kryptark  Technical White Paper v7.1',
        author='Kryptark Project',
        subject='Post-Quantum Encrypted Chat on X1 Blockchain: Hybrid ML-KEM/ML-DSA, Mobile Onboarding, X1 ID Names, Federation, X1 Sovereign Stack, Self-Custodial AI Trading Agents, Group Conversations, Stealth Payments, IPFS Archive',
        creator='ReportLab / Kryptark',
    )

    story = build_story(styles, DOC_W)
    doc.build(story, onFirstPage=make_cover_footer, onLaterPages=make_header_footer)
    print('PDF written to: ' + OUTPUT)
    # The site serves webapp/public/whitepaper.pdf (home page links to it); keep it identical.
    served = os.path.join(os.path.dirname(OUTPUT), 'webapp', 'public', 'whitepaper.pdf')
    import shutil
    shutil.copyfile(OUTPUT, served)
    print('Copied to:     ' + served)


if __name__ == '__main__':
    main()
