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
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.0*cm, 'TECHNICAL WHITE PAPER v6.0')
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
        P('ML-KEM-768  Ed25519  AES-256-GCM  HKDF-SHA256  Stealth Payments  IPFS Archive  Sovereign Identity',
          S['cover_tagline']),
        P('Federation  X1 Sovereign Stack  X1NS Aliasing  Group Conversations  Self-Custodial AI Trading Agents  Mobile Onboarding',
          S['cover_tagline']),
        SP(30),
        P('TECHNICAL WHITE PAPER', S['cover_meta']),
        P('Version 6.0  ' + datetime.date.today().strftime('%B %Y'), S['cover_meta']),
        SP(10),
        HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6),
    ]

    cover_data = [
        ['Component', 'Technology', 'Standard'],
        ['Key Exchange',      'ML-KEM-768 (Kyber)',                       'NIST FIPS 203'],
        ['Signing',            'Ed25519',                                  'RFC 8032'],
        ['Symmetric Enc.',     'AES-256-GCM',                              'NIST SP 800-38D'],
        ['Key Derivation',     'HKDF-SHA256',                              'RFC 5869'],
        ['Stealth Payments',   'X25519 ECDH + HKDF',                       'RFC 7748'],
        ['File Transfer',      'ML-KEM-768 (v3, current) + X25519 (legacy)','FIPS 203 / RFC 7748'],
        ['Message Archive',    'HKDF-SHA256 self-derived (v2)',            'PQ-safe, no DH/KEM'],
        ['Sovereign Identity',  'contactId via HKDF',                       'Wallet-unlinkable'],
        ['Mobile Onboarding',  'Soft wallet + WebAuthn passkey',           'FIDO2 PRF extension'],
        ['Federation',         'xCFP relay protocol',                      'RFC-style Ed25519'],
        ['X1NS Aliasing',      'SPL Name Service',                         'X1 mainnet'],
        ['Group Conversations','Pairwise fan-out, no shared key',          'No re-keying on removal'],
        ['AI Trading Agents',  'Self-custodial, own PQ identity + wallet', 'Owner policy, runtime-enforced'],
        ['Voice/Video',        'WebRTC DTLS-SRTP',                         'RFC 5764'],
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
        ('6',  'Mobile and No-Extension Onboarding',                          '11'),
        ('7',  'WebSocket Authentication: Ed25519 Challenge-Response',        '13'),
        ('8',  'Message Flow and Group Conversations',                       '14'),
        ('9',  'IPFS Message Archive: Permanent Encrypted History',           '16'),
        ('10', 'File Transfer: E2E Encrypted IPFS',                           '17'),
        ('11', 'Decentralised Storage: Today and the Roadmap',                '18'),
        ('12', 'Payments: Direct Transfers and Stealth Unlinkability',        '20'),
        ('13', 'Per-Payment Encrypted Receipts',                              '21'),
        ('14', 'Voice and Video Calls: WebRTC DTLS-SRTP',                     '22'),
        ('15', 'Server Architecture: The Thin Relay',                         '23'),
        ('16', 'Federation: The xCFP Relay Network',                         '24'),
        ('17', 'X1NS: Human-Readable Names for contactIds',                  '26'),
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
        dots = '.' * max(1, 68 - len(num) - len(title) - len(pg))
        story.append(P(
            '<font color="#7c3aed"><b>' + num + '.</b></font>  '
            '<font color="#1f2937">' + title + '</font>  '
            '<font color="#9ca3af">' + dots + '</font>  '
            '<font color="#7c3aed">' + pg + '</font>',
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
        'Deliver provably private, post-quantum-safe messaging with fresh per-message key material, and be honest in this document about exactly what that does and does not guarantee (Section 4).',
        'Eliminate the server as a point of trust: the relay stores nothing, knows nothing.',
        'Anchor identity on-chain without linking it to a wallet address or any real-world identity.',
        'Integrate payments natively: every conversation is also a payment channel, with full privacy available.',
        'Ensure permanent message history through encrypted IPFS archives, not held hostage by any server.',
        'Build a federated relay network so no single operator controls the infrastructure.',
        'Onboard anyone in a browser tab, with or without an existing wallet or extension.',
        'Provide a programmable AI agent interface so autonomous agents can participate as first-class citizens.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('LIVE', 'In production at https://kryptark.com on X1 mainnet since April 2026, federated across two independently operated relays.', doc_w, GREEN),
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
          'quantum hardware matures.', S['body']),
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
          'encrypted conversation history is stored in a content-addressed network, anchored '
          'on-chain so it is always discoverable by the parties involved.', S['body']),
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
        ['Post-quantum crypto',  'NO',     'NO',       'NO',       'NO',     'YES ML-KEM-768'],
        ['No phone/email reg.',  'NO',     'NO',       'NO',       'NO',     'YES wallet or soft wallet'],
        ['Wallet-unlinkable ID', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No server key/history','NO',     'NO',       'NO',       'NO',     'YES relay only'],
        ['Stealth payments',     'NO',     'NO',       'NO',       'NO',     'YES optional, 2-tx unlinked'],
        ['Encrypted IPFS archive','NO',    'NO',       'NO',       'NO',     'YES'],
        ['Forward secrecy (ratchet)','YES','Opt-in',   'YES',      'YES',    'Roadmap (Section 25)'],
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
        ['Federation (xCFP)', 'POST /api/relay/inbound\nEd25519 signed envelope',
         'Relay-to-relay message delivery\nGossip peer discovery', 'NO ciphertext only'],
        ['Blockchain (X1)', 'xchat_pq_v2 (F3ydfN...GduB) + xchat-sovereign\nPDA per contactId',
         'Commit identity key_hash\nAnchor IPFS CIDs on-chain\nRelay + identity v3 trust chain', 'NO hashes only'],
        ['X1NS (mainnet)', 'SPL Name Service + X1NS Registrar',
         'Human-readable name -> contactId aliasing', 'NO hashes only'],
        ['IPFS (vault.x1.xyz)', 'Kubo RPC API pin=true — single gateway today',
         'Store encrypted message batches\nE2E file ciphertext', 'NO ciphertext only'],
        ['X1 Sovereign Stack', 'xchat-publish CLI\nChrome MV3 Extension\nx1-bootstrap',
         'Publish websites to IPFS\nResolve *.x1 names in browser\nBootstrap resolver for non-extension', 'NO'],
        ['WebRTC (P2P)', 'DTLS-SRTP STUN',
         'Direct peer media stream\nNo server in media path', 'Peers only E2E'],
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
        '<b>Server-Zero:</b> The relay routes messages without reading them. No message history is persisted.',
        '<b>Client-Sovereign Keys:</b> All private keys are derived in the browser. The server never receives a key.',
        '<b>Sovereign Identity:</b> Your contactId is HKDF-derived from your signing key and never itself reveals your wallet — see Section 5 for the one known exception (on-chain archive anchoring).',
        '<b>Per-Message Key Freshness:</b> Every message uses a fresh ML-KEM encapsulation against the recipient\'s static public key, giving ciphertext unlinkability -- not forward secrecy (Section 4.2).',
        '<b>Permanent Archive:</b> Conversation history encrypted on IPFS, CID anchored on-chain forever.',
        '<b>Federation:</b> Multiple independent relay operators, none can censor the network.',
        '<b>No hard extension requirement:</b> a browser-generated soft wallet gets a new user to the same identity, on the same chain, with the same guarantees.',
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
          'The wallet is never touched again for messaging.', S['body']),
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
          '-- a real protocol addition (a post-quantum ratchet), not yet built; see Section 25. '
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
        P('4.4  Ed25519 Message Authentication', S['h2']),
        P('Each payload carries an Ed25519 signature bound to content, timestamp, and recipient '
          'stealthId. Messages without a valid signature are dropped with a fatal error. '
          'The signature lives inside the AES-GCM ciphertext, invisible to the relay. Ed25519 is '
          'also used for relay WebSocket authentication, identity registration authorization, '
          'X1NS name-claim proofs, and federation envelope signing.', S['body']),
        code_block(
            'digest = SHA-256(content_bytes || timestamp_u64_be || recipientStealthId)\n'
            'sig    = Ed25519.sign(digest, signPrivKey)\n'
            '// Recipient drops message if sig missing or invalid (fatal)', S),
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
        ['X25519 ECDH (stealth)',    '"xchat-stealth-v1"',         'stealthSeed for payment'],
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
        code_block(
            'walletSig --> HKDF --> signSeed --> signPrivKey\n'
            '                                        |\n'
            '                          contactId = HKDF(signPrivKey, "xchat-contact-id-v1")\n'
            '                          pdaSeed   = HKDF(signPrivKey, "xchat-pda-seed-v1")\n'
            '                                        |\n'
            '   Identity PDA = findProgramAddress(["xchat-id-v2", contactId (32 bytes)],\n'
            '                                     F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8)\n'
            '   Archive PDA  = findProgramAddress(["xchat-msg", pdaSeed, contactId],\n'
            '                                     F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8)', S),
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
          'A prior testnet-era program, '
          '<font face="Courier">EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc</font>, is kept only '
          'as a legacy reference and is no longer written to. '
          'The wallet is the fee payer but is NOT stored in the PDA data. An observer doing '
          'getSignaturesForAddress on the wallet could find the anchor transaction, but the PDA '
          'data itself contains only contactId + key_hash. A separate, newer identity record '
          '("identity v3", in the xchat-sovereign program) additionally binds a home relay domain '
          'and that relay\'s Ed25519 pubkey — see Section 16 for the trust chain this enables.', S['body']),
        P('The relay\'s GET /api/identity/contact/:contactId endpoint returns keys without '
          'the wallet address. Even a compromised relay database reveals only contactId to '
          'keys, not wallet to keys.', S['body']),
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

    story.append(banner('7', 'WebSocket Authentication: Ed25519 Challenge-Response', S, doc_w))
    story += [SP(8), P(
        'Earlier versions allowed any client knowing a victim\'s public contactId to connect to '
        'the relay as that contactId and receive their queued messages. The Ed25519 '
        'challenge-response protocol eliminates this attack: the server requires proof of '
        'possession of the Ed25519 signing private key before activating any WebSocket '
        'connection.', S['body']),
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
         'sig = Ed25519.sign(b64decode(nonce), state.pqIdentity.signPrivKey) --> { type: "auth_response", sig }'),
        ('5', 'Server verifies',
         'DER SPKI prefix (302a300506032b6570032100) + signPubKey bytes --> crypto.verify(null, pubKey, nonce, sig)'),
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
        'Existing connections are only displaced after new connection fully authenticates -- prevents displacement DoS.',
        'WS onopen does NOT activate the connection: activation waits for auth_success message.',
        '10-second timeout prevents hanging connections from consuming relay resources.',
        'Relay stores signPubKey in identityMap keyed by contactId: the two are never linked to a wallet.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('KEY PROPERTY', 'Relay authenticates users by contactId + Ed25519 sig only. Wallet address is never seen.', doc_w, GREEN),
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
         'digest = SHA-256(content || timestamp_u64_be || recipientStealthId)\nsig = Ed25519.sign(digest, signPrivKey)'),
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
          'maximum 200 per contactId. The queue is persisted to data/queue.json so it survives '
          'relay restarts. The queue is flushed immediately when the recipient authenticates '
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
          'to the shared group identifier instead of a single recipient. The relay cannot tell '
          'a group fan-out apart from N independent 1:1 sends; there is no group-identifying '
          'metadata in what it sees on the wire.', S['body']),
        P('This has a direct consequence for membership: removing someone from a group needs '
          'no re-keying, because there is no shared key to rotate -- they simply stop being '
          'included in future fan-out. The tradeoff is that this does not scale to very large '
          'channels the way a shared-key scheme would (message cost is O(N) per send), and a '
          'relay can observe timing correlation across a group\'s fan-out even though it cannot '
          'read any of it -- a disclosed, accepted limitation of this design choice rather than '
          'an oversight.', S['body']),
        P('Joining requires an explicit invitation and an explicit accept, not automatic '
          'membership on first contact. Group voice and video calls use a mesh topology, '
          'reusing the same call-signaling and privacy-mode infrastructure as 1:1 calls '
          '(Section 14). Group files use a single symmetric key for the file itself (one IPFS '
          'upload instead of N), with that key embedded inside each member\'s already '
          'individually-encrypted message rather than transmitted separately.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S9 IPFS ARCHIVE
    # ════════════════════════════════════════════════════════════════════════

    story += [SP(8),
        P('8.6  Fan-Out at Scale', S['h2']),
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
        SP(10)]

    story.append(banner('9', 'IPFS Message Archive: Permanent Encrypted History', S, doc_w))
    story += [SP(8), P(
        'Kryptark stores conversation history in a cryptographically linked list of AES-256-GCM '
        'encrypted batches on IPFS. The latest CID is anchored on the X1 blockchain. '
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
        P('A deprecated v1 scheme derived this key via X25519 ECDH between the two parties\' '
          'converted Ed25519 keys. It is no longer written; any v1-encrypted archive segment '
          'still on IPFS simply fails AES-GCM authentication on restore and is silently skipped '
          '— it cannot be mistaken for valid history.', S['body']),
        P('Archive Lifecycle', S['h2']),
    ]
    arch_data2 = [
        ['Trigger',                  'IPFS Upload','On-Chain Anchor','Notes'],
        ['Every 10 minutes',         'YES',        'NO',             'No wallet popup: silent background'],
        ['After 50 new messages',    'YES',        'NO',             'BATCH_MSG_THRESHOLD guard'],
        ['On clean logout',          'YES',        'YES',            'archiveAllPending(true): one wallet popup, only if there are new messages'],
        ['On login (catch-up)',       'NO',        'YES if needed',  'anchorPendingCids(): handles force-quit; compares local seq vs on-chain seq'],
    ]
    story.append(make_tbl(arch_data2, [doc_w*0.30, doc_w*0.14, doc_w*0.18, doc_w*0.38],
        [('TEXTCOLOR',(1,1),(1,1),GREEN),
         ('TEXTCOLOR',(2,1),(2,2),RED),
         ('TEXTCOLOR',(2,3),(2,4),GREEN)]))
    story += [SP(6),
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
            'cid     = POST vault.x1.xyz/ipfs/api/v0/add?pin=true\n\n'
            '// Attachment in encrypted chat message (<=5 MB):\n'
            '{ type:"xchat-file-v3", cid, name, mime, size, iv, kemCt }\n'
            '// >5 MB: { type:"xchat-file-v3", chunks:[{cid,iv},...], kemCt }\n'
            '// one KEM ciphertext covers every chunk; per-chunk keys derive from fileKey', S),
        P('10.2  v1 / v2 (legacy) — X25519 ECDH', S['h2']),
        P('Files sent before the v3 migration used the X25519 ECDH shared secret between the '
          'two parties\' converted Ed25519 keys — classical, not quantum-resistant. v1 is a '
          'single-blob format (<=5 MB); v2 added chunking for larger files with the same key '
          'derivation. Both remain readable for backward compatibility only; nothing new is '
          'encrypted this way.', S['body']),
        P('10.3  Personal Vault (Bookmarks) — Self-Encrypted', S['h2']),
        P('A separate "vault" feature lets a user store a file that only they can ever decrypt '
          '— no recipient, no shared secret. The key is derived purely from the owner\'s own '
          'private key, so even someone holding the CID cannot decrypt it without the owner\'s '
          'key. This uses the same X25519-derived key material as the legacy file format, but '
          'because it never leaves the owner\'s device, key exposure would require compromising '
          'the owner directly, not intercepting an exchange.', S['body']),
        code_block(
            'selfKey = HKDF-SHA256(ownPrivateKey, info="x1-bookmark-v1", len=32)\n'
            'ct      = AES-256-GCM.encrypt(selfKey, iv, fileBytes)\n'
            '// { type:"xchat-bookmark-v1", cid, name, mime, size, iv } — owner-only, ever', S),
        P('Privacy Proxy for Link Previews', S['h2']),
        P('URLs in messages are fetched server-side via /api/og, preventing client IP leakage '
          'to third-party websites. OG images are proxied via /api/proxy. YouTube uses the '
          'oEmbed API (clean JSON) rather than HTML scraping. The SSRF guard (isPrivateUrl) '
          're-validates on every redirect hop to prevent redirect-chain attacks. The proxy '
          'is limited to a maximum redirect depth of 5.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S11 DECENTRALISED STORAGE ROADMAP (NEW)
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('11', 'Decentralised Storage: Today and the Roadmap', S, doc_w))
    story += [SP(8),
        InfoBox('HONEST STATUS', 'Every IPFS operation today is hardcoded to a single gateway, vault.x1.xyz. This is a real single point of failure.', doc_w, AMBER),
        SP(6), P(
        'Message archives, file transfers, the personal vault, and website publishing (Section 18) '
        'all currently upload to and fetch from the same IPFS gateway. If vault.x1.xyz becomes '
        'permanently unavailable, in-flight uploads fail and previously-uploaded content becomes '
        'unfetchable until the gateway returns or a client-side fallback is shipped. Content is '
        'still end-to-end encrypted regardless of which gateway serves it — decentralising the '
        'storage layer is about availability and censorship-resistance, not confidentiality, '
        'which is already guaranteed by the encryption in Sections 4, 9, and 10.', S['body']),
        P('What Already Exists', S['h2']),
    ]
    for item in [
        'Relay CDN (server.js /api/content/:cid/*) already supports an optional local Kubo daemon via the IPFS_API_URL environment variable — not currently set on either production relay.',
        'The relay already gossips full website content between peers (site-announce) so a published site survives its home relay going offline — see Section 18.',
        'Every archive and file fetch enforces a hard byte cap (10 MB for archive batches, 50 MB for files) to prevent a malicious or corrupt CID from exhausting client memory.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8), P('Planned Fix, In Order', S['h2'])]
    for num, title, desc in [
        ('1', 'Install Kubo on both relays',
         'Each relay becomes a real IPFS node; set IPFS_API_URL=http://localhost:5001 in relay.env.\nThis alone makes the relay a pinning node for website content and identity snapshots.'),
        ('2', 'Add POST /api/pin { cid }',
         'After every client upload to vault.x1.xyz, fire-and-forget a re-pin request to the home\nrelay so a second, independent copy exists immediately.'),
        ('3', 'Fallback gateway list on the client',
         'Replace the single hardcoded vault.x1.xyz constant in xchat-archive.js and ipfs-upload.js\nwith an ordered list (vault.x1.xyz, ipfs.io, dweb.link); race all on fetch, take first success.'),
        ('4', 'Surface the relay\'s own gateway to clients',
         'Add ipfsGateway to GET /api/relay/info so relay operators can steer their users to their\nown IPFS node as the primary gateway.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(8),
        P('Message Recovery Across Devices — a Related, Smaller Gap', S['h2']),
        P('Cross-device recovery already works cleanly after a normal logout: disconnecting '
          'anchors the latest archive CID on-chain, and a new device reads that on-chain pointer '
          'and follows the CID chain backward. The gap is a browser crash, force-quit, or cookie '
          'clear on a device that never logged out cleanly — localStorage held the pointer to the '
          'most recent unanchored upload, and clearing it loses that pointer even though the '
          'encrypted content is still sitting on IPFS.', S['body']),
        P('The planned fix is a relay-held CID hint: after every IPFS upload the client POSTs '
          'contactId, cid, and seq to its home relay, signed with the same Ed25519 key already '
          'used for everything else (POST /api/archive-hint). The relay cannot read message '
          'content from this — it only ever sees a routing identity it already knows and a '
          'content hash it cannot decrypt — but it can hand the pointer back at next login if '
          'local storage came back empty, closing the gap with no new wallet popups and no fee '
          'change.', S['body']),
        SP(6),
        InfoBox('NOT YET LIVE', 'Neither /api/pin nor /api/archive-hint exist in the deployed server today — both are specified and ready to implement.', doc_w, AMBER),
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
            'ephPriv      = randomBytes(32)  // ephemeral X25519\n'
            'ephX25519Pub = X25519.getPublicKey(ephPriv)\n'
            'recipX25519  = edwardsToMontgomeryPub(recipSignPubKey)\n'
            'ecdhSecret   = X25519.getSharedSecret(ephPriv, recipX25519)\n'
            'stealthSeed  = HKDF-SHA256(ecdhSecret, salt=ephX25519Pub, info="xchat-stealth-v1")\n'
            'stealthPubKey = Ed25519.getPublicKey(stealthSeed)  // one-time Solana address\n\n'
            '// Tx1: Sender --> stealthPubKey (recipient real wallet never in Tx1)\n'
            '// conf.stealthEphPub = base64(ephX25519Pub) in encrypted message', S),
        P('Recipient Claim (No Wallet Popup)', S['h2']),
        code_block(
            'ephX25519Pub = b64decode(conf.stealthEphPub)  // 32 bytes, length validated\n'
            'ownX25519    = edwardsToMontgomeryPriv(signPrivKey)\n'
            'ecdhSecret   = X25519.getSharedSecret(ownX25519, ephX25519Pub)\n'
            'stealthSeed  = HKDF-SHA256(ecdhSecret, salt=ephX25519Pub, info="xchat-stealth-v1")\n'
            'stealthKey   = Keypair.fromSeed(stealthSeed)  // function scope only\n\n'
            '// Tx2: StealthAddress --> recipientRealWallet, signed by stealthKey\n'
            '// amount = balance - actualFee: stealth account closed at exactly 0\n'
            '// state.claimedStealthTxs (Set, persisted) prevents double-claim', S),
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

    story.append(banner('14', 'Voice and Video Calls: WebRTC DTLS-SRTP', S, doc_w))
    story += [SP(8), P(
        'Real-time voice and video calls use WebRTC. The media path is peer-to-peer: '
        'the relay is involved only in SDP/ICE signaling, never in the media stream. '
        'Call signaling is Ed25519-signed by the initiator and sent through the same '
        'authenticated channel as messages, so only authenticated users can initiate or answer '
        'calls, and the relay cannot forge a call invitation on someone\'s behalf.', S['body'])]
    for item in [
        '<b>DTLS for key exchange:</b> Peers negotiate a session key directly. No server involvement in media.',
        '<b>SRTP for media:</b> All audio/video encrypted by WebRTC natively.',
        '<b>STUN/ICE:</b> A relay operator can run a self-hosted STUN/TURN server (coturn); the client\'s default "balanced" mode prefers it over any third-party STUN, falling back to Google\'s public STUN only when a relay has none configured. TURN also covers symmetric-NAT connections that STUN alone cannot traverse.',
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
        P('Media is protected by DTLS-SRTP negotiated directly between participants, so a relay '
          'forwards packets it cannot read. That guarantee depends on the session description being '
          'authentic: the DTLS fingerprint travels inside it, so anything able to rewrite session '
          'descriptions could substitute its own and place itself inside the handshake.', S['body']),
        P('Kryptark therefore binds each signalling message to a signature covering the message body, '
          'and the <b>recipient</b> verifies it against keys checked on-chain. Verification performed by '
          'a relay is irrelevant here, because the relay is precisely the party being defended against. '
          'Once a peer has been seen to sign, an unsigned session description from that peer is refused '
          '-- so the signature cannot be stripped to disable the protection.', S['body']),
        SP(6),
        P('14.5  Screen Sharing and Adaptive Quality', S['h2']),
        P('Participants can share a screen during a video call. The shared surface replaces the outgoing '
          'video track on an already-negotiated sender, which requires no renegotiation and no additional '
          'signalling, so it works across a group mesh unchanged. Shared screens keep full resolution at a '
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
        'no private keys, and no plaintext of any kind. The production relay is managed by '
        'pm2, on HTTPS_PORT=9443 and PORT=4000.', S['body'])]
    store_data = [
        ['Data File / Type',          'Stored?',   'Duration',        'Notes'],
        ['data/identities.json',      'YES',       'Persistent',      'contactId -> keys + relayDomain + x1nsName. No wallet.'],
        ['data/names.json',           'YES',       'Persistent',      'X1NS name -> contactId aliases (Section 17).'],
        ['data/queue.json',           'YES',       '7 days, 200/key', 'pq_message blobs only. Persisted to disk.'],
        ['data/relay-identity.json',  'YES',       'Permanent',       'Relay Ed25519 keypair. Gitignored.'],
        ['data/relay-peers.json',     'YES',       'Persistent',      'Gossip peer list from /api/relay/peers.'],
        ['data/agents.json',          'YES',       'Persistent',      'Agent declarations. Cap: 10000.'],
        ['data/cache/',               'YES',       '7 days',          'IPFS CDN cache. Cap: 10 GB.'],
        ['Active WebSockets',         'In-memory', 'Until disconnect', 'contactId to WS handle. Cleared on disconnect.'],
        ['Message history',           'NO',        'N/A',             'No database. Never persisted.'],
        ['Private keys',              'NO',        'N/A',             'Never sent to server by design.'],
    ]
    story.append(make_tbl(store_data, [doc_w*0.25, doc_w*0.12, doc_w*0.16, doc_w*0.47],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(1,1),(1,7),AMBER),
         ('TEXTCOLOR',(1,8),(1,-1),RED),
         ('FONTSIZE', (0,0),(-1,-1),7.5)]))
    story += [SP(8), P('Security Hardening', S['h2'])]
    for item in [
        '<b>CORS:</b> Restricted to explicit ALLOWED_ORIGINS set. No wildcard.',
        '<b>CSP:</b> Content-Security-Policy with default-src none and explicit allowlists for each source type.',
        '<b>SSRF:</b> isPrivateUrl() covers RFC-1918, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, hex/decimal loopback. Re-validated on every redirect hop.',
        '<b>IP:</b> Rate limiting uses req.socket.remoteAddress only. X-Forwarded-For never trusted.',
        '<b>Relay frame injection:</b> conversation_cleared and message_deleted frames dropped client-side.',
        '<b>Key validation:</b> /api/identity validates mlKemPubKey length (1400-1700 chars) and signPubKey length (40-50 chars).',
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
         'POST https://recipRelay/api/relay/inbound { envelope: sig, blob }\nRecipient relay verifies Ed25519 sig, then delivers to recipient WebSocket or queues locally.'),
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
        P('Reverse Proxy Requirement', S['h2']),
        P('Relays behind a reverse proxy must proxy BOTH /api/ AND /.well-known/ '
          'to the relay backend. Proxying only /.well-known/ leaves federation key lookups '
          'and inbound message delivery broken. Set PUBLIC_URL=https://canonical.domain in '
          'relay.env to control the URL shown in /.well-known/xchat-agent.json. '
          'Inter-relay TLS uses rejectUnauthorized: false to accept self-signed certificates. '
          'The from_relay field accepts host:port format (e.g. 203.0.113.10:9443).', S['body']),
        P('On-Chain Relay Registration', S['h2']),
        P('Relay operators register on-chain via tools/xchat-relay-register.js. '
          'PDA seeds: ["xchat-relay-v1-pk", relay_pubkey[32]]. The fee_payer is NOT stored '
          'in the PDA -- the operator wallet is never linked to the relay identity on-chain. '
          'relay_signer co-signs to prove key ownership.', S['body']),
        code_block(
            'node tools/xchat-relay-register.js \\\n'
            '  --relay-identity data/relay-identity.json \\\n'
            '  --fee-payer wallet.json \\\n'
            '  --domain relay.x1\n\n'
            '// PDA: findProgramAddress(["xchat-relay-v1-pk", relayPubkey[32]],\n'
            '//                          DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8)', S),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S17 X1NS ALIASING (NEW)
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('17', 'X1NS: Human-Readable Names for contactIds', S, doc_w))
    story += [SP(8),
        InfoBox('DISAMBIGUATION', 'This section covers the OFFICIAL X1NS (SPL Name Service, mainnet). Section 18 covers a separate, xchat-specific name+content registry used only for website hosting.', doc_w, AMBER),
        SP(6), P(
        'A contactId is a 32-byte value, base58-encoded — accurate, but not something a person '
        'reads over a phone call. Kryptark lets any user link a name they already own on the '
        'official on-chain X1NS (SPL Name Service, deployed on X1 mainnet — program '
        '<font face="Courier">nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq</font>, registrar '
        '<font face="Courier">X1NS1M4Lh9zwpYe7Mi2RKyy7QWq7dRtqyr7KxsLyUn5</font>, with .x1, .xnt, '
        'and .xen top-level domains) to their contactId, so contacts can be added by name — '
        '<font face="Courier">alice.x1</font> — instead of a base58 string.', S['body']),
        P('Claiming a Name', S['h2']),
        P('POST /api/identity/claim-name links a domain to a contactId only after three '
          'independent checks all pass:', S['body']),
    ]
    for num, title, desc in [
        ('1', 'Proof of xchat identity',
         'xchatSig = Ed25519.sign(claimMsg, signPrivKey) — proves the caller controls the signing\nkey for the contactId being linked.'),
        ('2', 'Proof of wallet control',
         'walletSig = Ed25519.sign(claimMsg, walletPrivKey) — proves the caller controls the wallet\nthat owns (or claims to own) the X1NS domain.'),
        ('3', 'On-chain ownership check',
         'The relay independently queries the X1NS API for the domain\'s current registered owner\nand rejects the claim if the submitted wallet does not match.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(6),
        code_block(
            'claimMsg = "kryptark-name-claim:v1:{name}:{contactId}:{timestamp}"  // +/-5 min window\n'
            '// All three checks pass --> namesMap[name] = { contactId, claimedAt }\n'
            '// The wallet address itself is never stored -- only used transiently to verify.', S),
        P('Resolving a Name', S['h2']),
        P('GET /api/identity/resolve-name/:name returns the same shape as a direct contactId '
          'lookup. If the name is not claimed locally, the relay fans out to its actively-gossiping '
          'federation peers before giving up — names are relay-local state, not gossiped '
          'automatically, so a name claimed on one relay is discoverable from any relay in the '
          'network via this fallback.', S['body']),
        P('Name-Sync Gossip', S['h2']),
        P('After a successful local claim, the owning relay proactively gossips the new name to '
          'its peers (POST /api/relay/name-sync) so future lookups resolve in one hop instead of '
          'a fan-out. Locally-claimed entries always take precedence and are never overwritten by '
          'gossiped data. Every peer-sourced entry is marked source: "remote" in the API response, '
          'which signals the client to independently verify the returned keys against the on-chain '
          'identity PDA before trusting them for anything sensitive — the gossip channel accelerates '
          'discovery, it is not itself a trust root.', S['body']),
        P('Also available: GET /api/x1ns/resolve/:name and /api/x1ns/available/:name proxy the '
          'official X1NS API through the relay so a client\'s IP is never exposed directly to a '
          'third-party X1NS resolver.', S['body']),
        SP(8),
        InfoBox('INTEGRITY', 'from_relay on /api/relay/name-sync is Ed25519-signed and verified against the sending relay\'s on-chain-registered pubkey, the same envelope scheme as inbound message federation. See Section 21.', doc_w, GREEN),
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
        'distinct from the official X1NS covered in Section 17, which resolves names for '
        'contactId aliasing only and has no concept of hosted content.', S['body']),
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
          'recipient relayDomain from identityMap, and forward messages using Ed25519-signed '
          'envelopes with a per-request challenge-response. No single operator controls '
          'message routing.', S['body']),
        P('Layer 1: The xchat-sovereign Name + Content Registry (DNS Analogue)', S['h2']),
        P('Separately from the official X1NS in Section 17, the xchat-sovereign Anchor program '
          '(DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8, X1 <b>mainnet</b>) maintains its own '
          'name registry purpose-built for hosting: each name resolves to a { CID, relayDomain } '
          'record for website content, not just a contactId.', S['body']),
        P('Address format: contactId@relay.domain.x1 encodes both the messaging identity '
          'and the home relay in a single resolvable address.', S['body']),
        P('Layer 2: xchat-publish CLI (Web Host Analogue)', S['h2']),
        P('tools/xchat-publish.js allows any user to publish a website to the X1 sovereign '
          'network in a single command. The CLI: (1) scans the directory recursively and '
          'hashes all files; (2) builds a JSON manifest with filename, content-type, and '
          'SHA-256 hash for each file; (3) signs the manifest with the user\'s Ed25519 key; '
          '(4) uploads all files to vault.x1.xyz IPFS (pin=true); '
          '(5) anchors the root CID on-chain via the xchat-sovereign program; '
          '(6) prints the DNS TXT record for traditional DNS bridge to the .x1 name.', S['body']),
        code_block(
            '# Publish a directory to the xchat-sovereign name registry\n'
            'node tools/xchat-publish.js ./mysite --name alice.x1 --wallet wallet.json\n\n'
            '# Output: IPFS CID, on-chain tx signature, DNS TXT record\n'
            '# Serve: https://relay.x1.xyz/api/content/{cid}/index.html\n'
            '# TXT record: _xchat.alice.x1  "cid=Qm... relay=kryptark.com"', S),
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
        '<b>Verification:</b> SHA-256 of every file verified client-side against the manifest, regardless of source.',
        '<b>Rendering:</b> Content rendered in a sandboxed iframe to prevent XSS from untrusted site content.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        P('Bootstrap Resolver: x1-bootstrap/', S['h2']),
        P('x1-bootstrap/ is an HTTPS resolver for users who do not have the Chrome extension. '
          'It resolves names to CIDs, verifies the manifest, and renders the site in a '
          'sandboxed iframe. A service worker caches resolved content for offline access. '
          'This provides the same resolution guarantee without requiring browser extension '
          'installation.', S['body']),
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
          'relay endpoints, WebSocket URL, npm package list, airdrop program address, '
          'and step-by-step onboarding instructions. The URL is constructed from PUBLIC_URL '
          'env var or req.headers.host -- X-Forwarded-Host is never used (attacker-controlled).', S['body']),
        code_block(
            'GET /.well-known/xchat-agent.json\n\n'
            '{\n'
            '  "relay": "https://kryptark.com",\n'
            '  "websocket": "wss://kryptark.com/ws",\n'
            '  "api": { "identity": "/api/identity", "relay": "/api/relay",\n'
            '           "agents": "/api/agents" },\n'
            '  "airdrop_program": "9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR",\n'
            '  "npm_packages": ["@noble/post-quantum", "@noble/curves", "@noble/hashes",\n'
            '                   "@noble/ciphers", "@solana/web3.js"],\n'
            '  "onboarding_steps": [ /* step-by-step agent onboarding */ ]\n'
            '}', S),
        P('Agent Onboarding Flow', S['h2']),
    ]
    for num, title, desc in [
        ('1', 'Fetch manifest',
         'GET /.well-known/xchat-agent.json -- obtain relay base URL, WebSocket URL, airdrop program address'),
        ('2', 'Generate Ed25519 keypair',
         'EVM/secp256k1 agents: generate fresh Ed25519 keypair (no chain connection required).\nSolana agents: use existing wallet or derive from HKDF like human users.'),
        ('3', 'Request airdrop',
         'requestAgentAirdrop(keypair, rpcUrl) in xchat-pq-chain.js -- calls program 9zkypzF... on X1 mainnet.\nAnchor discriminator: sha256("global:airdrop")[0:8]. Requires a tiny seed amount of XNT already held.'),
        ('4', 'Derive identity',
         'Same HKDF derivation as human users: walletSig -> ML-KEM keypair + Ed25519 keypair -> contactId.'),
        ('5', 'Register identity',
         'POST /api/identity { contactId, mlKemPubKey, signPubKey, sig } -- Ed25519 sig over "contactId:mlKemPubKey:signPubKey"'),
        ('6', 'Declare as agent',
         'declareAgent(apiBase, contactId, signPrivKey, { type, description, capabilities }) in xchat-pq-chain.js\nPOST /api/agents/register with Ed25519 sig over "agent-declare:<contactId>:<type>"'),
        ('7', 'Connect WebSocket',
         'wss://.../ws?contactId=<cid> -- complete Ed25519 challenge-response (Section 7)'),
        ('8', 'Send/receive messages',
         'Full PQ E2E encryption: ML-KEM-768 + AES-256-GCM + Ed25519. Same as human users.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story += [SP(8),
        P('Agent Registry', S['h2']),
    ]
    agent_api_data = [
        ['Endpoint',                   'Method', 'Auth',         'Notes'],
        ['POST /api/agents/register',  'POST',   'Ed25519 sig',  'Sig over "agent-declare:<cId>:<type>". Rate: 5/min.'],
        ['DELETE /api/agents/register','DELETE', 'Ed25519 sig',  'Sig over "agent-undeclare:<cId>". Removes declaration.'],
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
        ['PQ E2E messaging',        'YES',       'Full ML-KEM-768 + AES-256-GCM + Ed25519'],
        ['Send XNT payments',       'YES',       'state.walletKeypair alternative to walletProvider. Direct or stealth, no popup.'],
        ['Stealth payment claim',   'YES',       'confirmPayment() supports walletKeypair. No browser wallet needed.'],
        ['IPFS file upload',        'YES',       'ipfs-upload.js: E2E encrypt (v3, ML-KEM-768) -> vault.x1.xyz -> embed CID in message'],
        ['IPFS file download',      'YES',       'fetchAndDecryptV3(): fetch CID -> decapsulate -> decrypt'],
        ['Website publishing',      'YES',       'xchat-publish CLI: scan dir -> hash -> sign -> IPFS -> on-chain anchor'],
        ['X1NS name claim/resolve', 'YES',       'Same claim-name / resolve-name flow as human users (Section 17)'],
        ['Vault access',            'YES',       'Owner-only HKDF(privateKey, "x1-bookmark-v1") encryption'],
        ['Voice/video calls',       'NO',        'WebRTC requires browser media stack. Hard technical wall for agents.'],
        ['Agent types',             '--',        'assistant, translator, notifier, bridge, oracle, moderator, custom'],
    ]
    story.append(make_tbl(agent_cap_data, [doc_w*0.28, doc_w*0.12, doc_w*0.60],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-2),GREEN),('TEXTCOLOR',(1,-1),(1,-1),RED),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('FONTSIZE',(0,0),(-1,-1),8)]))
    story += [SP(8),
        InfoBox('AIRDROP', 'Program 9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR on X1 mainnet funds new agent accounts.', doc_w, GREEN),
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
        P('Memory persists locally by default and can optionally be snapshotted to IPFS as '
          'ciphertext for portability across hosts. Anchoring the latest snapshot pointer '
          'on-chain (so a new host with nothing local can restore memory purely from the '
          'chain) is available but off by default, for the same reason on-chain archive '
          'anchoring is off by default for human users -- see Section 21.', S['body']),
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
        SP(10)]

    story.append(banner('20', 'Privacy Model: What Leaks and What Does Not', S, doc_w))
    story.append(SP(8))
    priv_data = [
        ['Observer',          'Can See',                                      'Cannot See'],
        ['Relay Server',
         'contactId (routing + WS auth)\nTimestamp, online status\nIP address of connection',
         'Message content\nFile content\nPayment details\nWallet address (WS auth is contactId-based)'],
        ['X1 Blockchain\n(identity anchor, one-time)',
         'This wallet funded this contactId\'s identity anchor (fee payer is public on any transaction)\nkey_hash (a hash, not the keys themselves)',
         'Any message or file\nWhich other contactIds this identity talks to\nPayment parties (stealth path)'],
        ['X1 Blockchain\n(identity, PQ key commitment,\narchive + agent-memory anchors)',
         'If enabled: this wallet anchors pdaSeed-based archive pointers, correlatable across every contact this identity has ever anchored',
         'Message or file content (still just an encrypted CID pointer)\nAnything at all, if left off (Section 21)'],
        ['IPFS (vault.x1.xyz)',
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
         'Call audio/video (DTLS-SRTP)\nWho the call is between\nEither party\'s IP, in "relay" call-privacy mode (media routed through TURN)'],
    ]
    story.append(make_tbl(priv_data, [doc_w*0.18, doc_w*0.40, doc_w*0.42],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-1),AMBER),('TEXTCOLOR',(2,1),(2,-1),GREEN),
         ('FONTSIZE', (0,1),(-1,-1),7),('VALIGN',(0,0),(-1,-1),'TOP'),
         ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story += [SP(8),
        InfoBox('REMAINING LEAKS',
            'Relay sees client IP on connection. Federation peers see sender relayDomain and recipient contactId. Default-mode calls exchange peer IPs directly (avoidable with call-privacy "relay" mode). On-chain archive/memory anchoring, if a user opts into it, links the anchoring wallet across that identity\'s conversations (Section 21) -- off by default.', doc_w, AMBER),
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
         'On-chain archive and agent-memory anchoring (Sections 9 and 19) is the one place a '
         'PDA-locating seed has to travel inside an on-chain transaction\'s own data for the '
         'program to find the right account -- which is why, unlike every other feature in this '
         'stack, it is <b>on by default</b>, paid by a disposable one-use address so no anchor is traceable to the user\'s wallet. The periodic path -- '
         'encrypted IPFS archiving plus the relay-backed archive-hint fallback (Section 11) -- '
         'gives the same cross-device message recovery without any on-chain transaction at all. '
         'Anchoring on top of that is available for anyone who wants the extra durability of a '
         'permanent on-chain pointer and is comfortable with that specific transaction being '
         'linked to the wallet that pays it; it is not required for normal use.'),
        ('Per-Message Key Freshness with a Post-Quantum KEM',
         'ML-KEM ciphertext is 1088 bytes per message versus 64 bytes for ECDH-P256 -- a 17x '
         'overhead, accepted for genuine per-message ciphertext unlinkability: no shared secret '
         'is ever reused across two messages, and every message is independently post-quantum '
         'resistant. Each message encapsulates against the recipient\'s public key with a fresh '
         'ephemeral operation rather than reusing a session-level secret. A full ratchet '
         'construction (as in Signal\'s Double Ratchet) -- rotating the underlying key material '
         'itself so that a future key compromise cannot reach past messages -- is a valuable, '
         'commonly-cited property that not every secure messenger implements, and is on '
         'Kryptark\'s roadmap as a post-quantum ratchet (Section 25) rather than something this '
         'design currently claims to provide.'),
        ('Stealth Payments: The Two-Signature Problem',
         'Making a blockchain payment without linking sender and recipient requires the recipient '
         'to control a one-time address derivable from public information shared by the sender, '
         'without that information being linkable to either party by a chain observer. The solution '
         'is X25519 ECDH with an ephemeral key: the sender generates a fresh ephemeral X25519 '
         'keypair, computes ECDH with the recipient\'s converted Ed25519 key, and embeds only the '
         'ephemeral public key in the encrypted message. The recipient derives the stealth seed '
         'from their own signing key and the ephemeral public. A chain observer sees two unrelated '
         'transactions with no connection between them.'),
        ('IPFS Archive: Force-Quit CID Orphaning',
         'Uploading to IPFS is cheap (no wallet popup). Anchoring the CID on-chain requires a '
         'wallet transaction, which was triggering disruptive popups every 10 minutes. The fix was '
         'an anchorOnChain flag: periodic archives are IPFS-only. Logout triggers one wallet popup '
         'for all pending anchors. The remaining problem: a browser crash or force-quit leaves '
         'IPFS batches uploaded but never anchored on-chain. Solution: anchorPendingCids() at login '
         'reads local archive state, checks on-chain seq numbers, and anchors any batches where '
         'local seq exceeds on-chain seq. The one case this cannot cover — localStorage itself '
         'being cleared before that next login — is addressed by the relay-hint plan in Section 11.'),
        ('Bootstrapping a Wallet That Cannot Yet Pay',
         'A soft wallet is generated client-side with a zero balance, but every on-chain action '
         '(the identity anchor itself) costs a fee. The relay cannot simply hand out XNT to any '
         'caller, or it becomes a free money faucet. The solution constrains the co-signed '
         'transaction tightly: exactly one instruction, targeting exactly the faucet program, '
         'with the relay itself as fee payer — so the worst a malicious client can do is waste '
         'the relay\'s own compute, not drain funds, capped further by a 3-claims-per-IP-per-day '
         'limit.'),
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
        ('X1NS Name-Sync Gossip Integrity',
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
          'uses ECDH (not fully post-quantum, partial PQXDH announced); relies on centralised servers; '
          'has no blockchain identity, no federation, and no payments. Its per-session Double Ratchet is powerful '
          'but the KEM step is still breakable by a sufficiently large quantum computer.', S['body']),
        P('vs. Telegram', S['h2']),
        P('Telegram\'s default conversations are server-encrypted (Telegram holds keys). Secret Chats '
          'are E2E but require a phone number, are not per-message forward-secret, and store metadata '
          'on Telegram servers. No PQC, no blockchain identity, no payments, no federation.', S['body']),
        P('vs. Matrix / Element', S['h2']),
        P('Matrix is the closest philosophical cousin: federated, open, E2E via Megolm ratchet. '
          'Federation leaks metadata across homeservers, accounts require server registration, '
          'and there is no PQC, no blockchain identity, no stealth payments. Matrix federation '
          'uses DNS (centralised infrastructure); xCFP federation uses on-chain relay registry '
          'and Ed25519-signed envelopes with no centralised name resolution required to route.', S['body']),
        SP(6),
    ]
    ext_data = [
        ['Feature',                    'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'Kryptark'],
        ['E2E encryption default',     'YES',    'NO',       'YES',      'YES',    'YES'],
        ['Post-quantum crypto',        'Partial','NO',       'NO',       'NO',     'YES Full'],
        ['Forward secrecy (ratchet)',  'YES',    'NO',       'YES',      'YES',    'Roadmap'],
        ['No phone/email required',    'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Wallet-unlinkable identity', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No-extension onboarding',    'NO',     'NO',       'NO',       'NO',     'YES soft wallet + passkey'],
        ['No server key storage',      'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Stealth payments',           'NO',     'NO',       'NO',       'NO',     'YES optional'],
        ['Encrypted history archive',  'NO',     'NO',       'NO',       'NO',     'YES IPFS'],
        ['Federation',                 'NO',     'NO',       'NO',       'YES',    'YES xCFP'],
        ['On-chain identity anchor',   'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Human-readable identity alias','NO',   'NO',       'NO',       'NO',     'YES X1NS'],
        ['Self-custodial AI agents',   'NO',     'Bots (3rd-party, custodial)','NO','NO', 'YES, own wallet + policy'],
        ['Link preview IP privacy',    'NO',     'NO',       'NO',       'NO',     'YES proxy'],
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
        'ML-KEM-768 as the sole key exchange for messages and current-generation (v3) file transfer: no classical fallback that could be targeted.',
        'AES-256-GCM: Grover halves effective key length to 128 bits -- still computationally infeasible.',
        'Message archive keys (v2) are pure HKDF-SHA256, not Diffie-Hellman -- no discrete-log assumption anywhere in that path.',
        'Ed25519 signatures live inside AES-GCM ciphertext: an attacker must break AES-GCM first to reach a signature.',
        '<b>Signature layer:</b> message signing, WebSocket authentication and relay registration are '
        '<b>hybrid Ed25519 + ML-DSA-65 (FIPS 204)</b>. Both signatures must verify, and once a peer\'s '
        'post-quantum key is known a valid ML-DSA signature becomes mandatory from them -- so an attacker '
        'who breaks Ed25519 cannot simply omit it and be mistaken for an older client. Each signing '
        'purpose carries its own domain tag, so a signature made for one can never be replayed as another.',
        '<b>Remaining classical element:</b> wallet-level transaction signing is defined by the chain, not by this protocol, and is out of scope until X1 itself adopts post-quantum signatures.',
        '<b>Known gap:</b> legacy v1/v2 file transfers and the personal vault still use X25519-derived keys; only newly-created v3 file transfers are fully post-quantum.',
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
        '<b>Deterministic:</b> Your identity is reproducible from a single wallet signature. No backup phrase, no key export, no account recovery service.',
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
         'The entire ML-KEM-768 stack runs in the browser with no extensions or binaries. '
         '@noble/post-quantum provides a pure-JavaScript FIPS 203 implementation. Any user with '
         'a modern browser can use post-quantum encryption with zero setup — with or without an '
         'existing wallet.'),
        ('Full-Featured Identity With No Pre-Existing Wallet',
         'The soft-wallet + passkey path (Section 6) generates the same PQ identity, on the same '
         'chain, with the same on-chain anchor, as an extension wallet — funded automatically by a '
         'tightly-scoped relay co-signature so a zero-balance browser session becomes a fully '
         'self-sovereign account with one tap.'),
        ('Key Derivation from Wallet Signature Eliminates Key Management',
         'Deriving all keys from a single wallet signature via HKDF eliminates key registration, '
         'backup, and recovery problems that plague other systems. The wallet IS the root of trust. '
         'Recover your wallet phrase (or soft-wallet seed) and you recover all Kryptark keys and '
         'conversation history.'),
        ('Wallet-Unlinkable contactId Without ZK Proofs',
         'Kryptark achieves wallet-unlinkable identity using only hash functions and HKDF: no '
         'zero-knowledge proofs, no ring signatures. The construction achieves full '
         'unlinkability with primitives available in every browser.'),
        ('Stealth Payments Without Smart Contracts',
         'Kryptark\'s stealth payment system requires no on-chain program, no ZK proof, and no '
         'special transaction type. It works with standard SystemProgram.transfer. Unlinkability '
         'is achieved entirely off-chain through ECDH key derivation.'),
        ('Permanent Encrypted History Without a Server',
         'The IPFS linked-list archive with on-chain CID anchoring solves the "server holds your '
         'history hostage" problem. Your conversation history is encrypted with a key only you '
         'hold, stored on a content-addressed network, and anchored on-chain for verifiable '
         'discoverability. It survives server outages, migrations, and company shutdowns — though '
         'today it still depends on a single IPFS gateway, honestly disclosed in Section 11.'),
        ('xCFP Federation: Decentralised Relay Network',
         'The xCFP protocol brings SMTP-style federation to post-quantum encrypted messaging. '
         'Multiple independent relay operators interoperate via Ed25519-signed envelopes and '
         'per-request challenge-response authentication, now strengthened by an on-chain '
         'relay-pubkey trust chain (identity v3) that lets clients detect DNS hijacking or relay '
         'impersonation.'),
        ('Human-Readable Identity Without Sacrificing the Trust Model',
         'X1NS name aliasing (Section 17) turns an unreadable contactId into a name a user already '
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
         'The .well-known/xchat-agent.json bootstrap, agent registry, and walletKeypair '
         'alternative make AI agents equal participants in the Kryptark network. Agents can '
         'send post-quantum encrypted messages, make payments, claim X1NS names, and publish '
         'websites with only an Ed25519 keypair -- no browser, no wallet extension, no special '
         'setup. The airdrop program on X1 mainnet funds new agent accounts automatically.'),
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
            'ML-KEM-768 + Ed25519 + AES-256-GCM end-to-end encryption for messages',
            'contactId: wallet-unlinkable messaging identity derived via HKDF, independent pdaSeed for on-chain anchoring',
            'On-chain identity anchor via xchat_pq_v2 (F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8), X1 mainnet',
            'Mobile / no-extension onboarding: soft wallet + relay-funded bootstrap; optional WebAuthn passkey protection, or a passkey-direct account with no locally-stored seed at all',
            'Direct XNT payments plus optional stealth address payments (X25519 ECDH, two-tx unlinkability)',
            'Per-payment selective disclosure receipts (3 modes)',
            'IPFS encrypted message archive — self-derived HKDF keys (v2), no DH/KEM in the archive path; the CID chain is anchored on-chain so history is recoverable from the blockchain alone (Section 21)',
            'Delivery-acknowledgement + one retry on every message, closing the "relay said delivered but it never arrived" gap; WebSocket heartbeat detects a silently-dropped connection within seconds',
            'Relay-backed archive-hint fallback (POST /api/archive-hint) for cross-device recovery without a prior clean logout',
            'File transfer v3 (ML-KEM-768, post-quantum); v1/v2 (X25519) kept for backward compatibility only',
            'Personal encrypted vault (self-only decryption)',
            'WebRTC voice and video calls, 1:1 and mesh group calls, with a self-hosted STUN/TURN privacy mode that avoids third-party STUN by default',
            'Group conversations ("Arks"): pairwise per-member fan-out with no shared group key, so member removal needs no re-keying',
            'Peer-exchanged profile pictures and display names — never centrally published, shared only with the parties in a conversation',
            'Link previews via server-side privacy proxy (no IP leak); optional relay-proxied IPFS uploads and RPC calls for the same reason',
            'WebSocket Ed25519 challenge-response auth',
            'Federation: xCFP relay-to-relay delivery with Ed25519 signed envelopes, deployable across any number of independently-operated relays',
            'X1NS human-readable name aliasing for contactIds, with signed cross-relay gossip and privacy-proxied resolution',
            'X1 Sovereign Stack: xCFP + xchat-sovereign name/content registry + xchat-publish + Chrome MV3 extension + bootstrap resolver, all on X1 mainnet',
            'Self-custodial in-group AI agents with their own PQ identity and wallet: owner/granted-member spend permissions, an owner-signed and runtime-enforced trading policy, XDEX swaps, scheduled recurring actions, and read-only bridge monitoring — see Section 19',
            'Bootstrap AI Agent Protocol: .well-known manifest, agent registry, on-chain airdrop funding',
            'On-chain relay registry v2 and identity v3 relay-pubkey trust chain',
            'Hybrid Ed25519 + ML-DSA-65 (FIPS 204) signing across messages, WebSocket authentication and relay registration, with a write-once on-chain commitment to each identity\'s post-quantum key',
            'Contact keys verified against the blockchain on every path that adopts them, failing closed rather than trusting a relay\'s answer',
            'Signed call setup verified by the recipient, with per-peer pinning so the signature cannot be stripped',
            'Batched Ark fan-out: bounded, per-envelope accounted, removing group size as a transport limit',
            'Screen sharing, and adaptive video quality that keeps upload within a few megabits at any group size',
            'Installable client that pins application code and the cryptographic library to a single origin',
            'Single-command self-hosting for a relay, with optional encrypted content storage and call assistance',
            'Agent knowledge bases and standing directives, held in encrypted agent memory and portable with the agent',
            'Agent web access with fund-moving tools disabled for the remainder of any turn that read untrusted content',
        ]),
        ('Near Term', '#f59e0b', [
            'TURN server integration for calls behind symmetric NAT is live where an operator configures it; broadening default coverage as more relays adopt it',
            'Multi-relay redundancy for identity registration (register on more than one relay)',
            'Canonical build measurement published on-chain, and independent verification of the loaded application against it from outside the page -- the remaining step described in Section 25',
            'Requiring signed call setup unconditionally, once clients have broadly updated',
            'A published client library for identity derivation, envelope encryption and on-chain verification, so third-party clients and agents cannot get these subtly wrong',
        ]),
        ('Medium Term', '#a78bfa', [
            'A post-quantum ratchet for true forward secrecy, layered on top of today\'s per-message key freshness (Section 4.2)',
            'Confidential Transfers (SPL Token-2022) for amount-hiding payments on a wrapped asset, alongside the existing stealth-address native-XNT path -- design complete, mint and client wiring not yet built',
            'Multi-device support with device key attestation',
            'Message search (client-side, encrypted index)',
            'contactId rotation: re-derive with new label, notify contacts',
            'Migrate remaining legacy (v1/v2) file-transfer and vault paths off X25519 where compatibility allows',
        ]),
        ('Long Term', '#9ca3af', [
            'Decentralised relay via libp2p (no central server)',
            'Onion routing for IP-level anonymity',
            'DAO governance of relay infrastructure',
            'Cross-chain identity (Ethereum, Cosmos, Bitcoin via Taproot)',
            'Confidential group payments (threshold encryption)',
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
          'encryption with fresh per-message key material, blockchain-anchored wallet-unlinkable '
          'identity, a zero-knowledge relay server, optional stealth payment routing, encrypted '
          'IPFS message archives, self-custodial AI trading agents, group conversations with no '
          'shared key, a federated relay network, human-readable identity aliasing, and a '
          'four-layer decentralised internet stack -- all in a browser-native application that '
          'requires no registration beyond a wallet signature, and no pre-existing wallet at all '
          'if the user starts from a soft wallet.', S['body']), SP(6), P(
        'This document was written directly from the deployed source — every code sample, '
        'endpoint, and PDA layout above was read out of the files that actually ship, not carried '
        'forward from an earlier draft. Where the implementation has a known limitation — the '
        'single default IPFS upload gateway, the still-classical Ed25519 signing layer, no '
        'ratchet yet for true forward secrecy — it is disclosed here rather than smoothed over, '
        'with a concrete plan attached in the roadmap above.', S['body']), SP(6), P(
        'The sovereign identity model Kryptark demonstrates is a template for how any blockchain '
        'application could handle user identity. The era of "wallet address as username" is a '
        'privacy problem that Web3 does not have to accept. Kryptark shows the alternative is '
        'buildable and deployable today in a browser tab — reachable, too, by someone who has '
        'never held a crypto wallet before.', S['body']), SP(6), P(
        'The X1 Sovereign Stack and X1NS aliasing take this further: not just private messaging, '
        'but a complete sovereign internet where names are owned by keys, websites are pinned '
        'across relay nodes, and the infrastructure is governed by the users who run it.', S['body']),
        SP(12), HR(color=PURPLE, thickness=2), SP(8),
    ]

    final_data = [
        ['Live Application',    'https://kryptark.com\nX1 Mainnet  Browser-native  No pre-existing wallet required'],
        ['Federation',          'Deployable across any number of independently-operated relays; each installation federates via the xCFP protocol (Section 16)'],
        ['Cryptographic Stack', 'ML-KEM-768 (FIPS 203)  Ed25519 (RFC 8032)  AES-256-GCM  HKDF-SHA256  X25519 (legacy paths)'],
        ['On-Chain Programs',   'xchat_pq_v2: F3ydfNgdM89BK5hDh7amVmt8AAGQSYCX1afb3EWZKGh8  (identity + archive, mainnet)\nxchat-sovereign: DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8  (relay registry + hosting names, mainnet)\nX1NS: nameQyUhZQQgnirGbbJRR9ECWSdq1W7mMaNUZZTBvtq  (SPL Name Service, mainnet)\nAgent airdrop: 9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR  (mainnet)'],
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
        title='Kryptark  Technical White Paper v6.0',
        author='Kryptark Project',
        subject='Post-Quantum Encrypted Chat on X1 Blockchain: Mobile Onboarding, X1NS Aliasing, Federation, X1 Sovereign Stack, Self-Custodial AI Trading Agents, Group Conversations, Stealth Payments, IPFS Archive',
        creator='ReportLab / Kryptark',
    )

    story = build_story(styles, DOC_W)
    doc.build(story, onFirstPage=make_cover_footer, onLaterPages=make_header_footer)
    print('PDF written to: ' + OUTPUT)


if __name__ == '__main__':
    main()
