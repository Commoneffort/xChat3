#!/usr/bin/env python3
"""
xChat PQ — Technical White Paper PDF Generator
Uses ReportLab to produce a polished, multi-section PDF.
Version 3.0 — updated 2026-03-20 to reflect Federation, X1 Sovereign Stack,
AI Agent Protocol, WebSocket Ed25519 auth, and seven security audits.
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

OUTPUT = '/home/owlx1/QChat/xchat-pq-whitepaper.pdf'

# ── Styles ────────────────────────────────────────────────────────────────────

def build_styles():
    base = getSampleStyleSheet()

    def S(name, parent='Normal', **kw):
        return ParagraphStyle(name, parent=base[parent], **kw)

    return {
        'cover_title': S('cover_title',
            fontSize=36, leading=44, textColor=WHITE,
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
    def wrap(self, availW, availH):
        return self.width, 36
    def draw(self):
        c = self.canv
        bg = (HexColor('#1a2a1a') if self.color == GREEN else
              HexColor('#2a1a1a') if self.color == RED else
              HexColor('#2a2a1a'))
        c.setFillColor(bg)
        c.roundRect(0, 0, self.width, 36, 5, fill=1, stroke=0)
        c.setStrokeColor(self.color); c.setLineWidth(1)
        c.roundRect(0, 0, self.width, 36, 5, fill=0, stroke=1)
        c.setFillColor(self.color); c.rect(0, 0, 4, 36, fill=1, stroke=0)
        c.setFillColor(self.color); c.setFont('Helvetica-Bold', 9)
        c.drawString(12, 22, self.label)
        c.setFillColor(GREY_LIGHT); c.setFont('Helvetica', 9)
        c.drawString(12, 10, self.text[:110])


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

def make_tbl(data, widths, extra_cmds=None):
    cmds = [
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('FONTNAME',      (0, 1), (-1, -1), 'Helvetica'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]
    if extra_cmds:
        cmds.extend(extra_cmds)
    tbl = Table(data, colWidths=widths)
    tbl.setStyle(TableStyle(cmds))
    return tbl

def step_tbl(num, title, desc, color=PURPLE):
    data = [[' ' + num + ' ', title + '\n' + desc]]
    t = Table(data, colWidths=[0.8*cm, DOC_W - 0.8*cm])
    t.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (0, 0), color),
        ('BACKGROUND',    (1, 0), (1, 0), HexColor('#1a1a1f')),
        ('TEXTCOLOR',     (0, 0), (0, 0), WHITE),
        ('TEXTCOLOR',     (1, 0), (1, 0), TBL_LIGHT),
        ('FONTNAME',      (0, 0), (0, 0), 'Helvetica-Bold'),
        ('FONTNAME',      (1, 0), (1, 0), 'Courier'),
        ('FONTSIZE',      (0, 0), (-1, -1), 8),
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
        'xChat PQ  Post-Quantum Encrypted Chat on X1 Blockchain')
    canvas.setFillColor(PURPLE_LIGHT)
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.0*cm, 'TECHNICAL WHITE PAPER v3.0')
    canvas.setFillColor(BG_MID)
    canvas.rect(0, 0, PAGE_W, 1.2*cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(0, 1.2*cm, PAGE_W, 1.5, fill=1, stroke=0)
    canvas.setFillColor(GREY_MID); canvas.setFont('Helvetica', 8)
    canvas.drawString(MARGIN, 0.45*cm,
        '2026 xChat PQ Project  X1 Blockchain  All cryptographic primitives are NIST-standardised or IETF-specified')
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
        P('xChat PQ', S['cover_title']),
        P('Post-Quantum Encrypted Chat on X1 Blockchain', S['cover_sub']),
        SP(8),
        HR(color=PURPLE, thickness=2, spaceB=10, spaceA=10),
        P('ML-KEM-768  Ed25519  AES-256-GCM  HKDF-SHA256  Stealth Payments  IPFS Archive  Sovereign Identity',
          S['cover_tagline']),
        P('Federation  X1 Sovereign Stack  AI Agent Protocol',
          S['cover_tagline']),
        SP(30),
        P('TECHNICAL WHITE PAPER', S['cover_meta']),
        P('Version 3.0  ' + datetime.date.today().strftime('%B %Y'), S['cover_meta']),
        SP(10),
        HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6),
    ]

    cover_data = [
        ['Component', 'Technology', 'Standard'],
        ['Key Exchange',      'ML-KEM-768 (Kyber)',     'NIST FIPS 203'],
        ['Signing',           'Ed25519',                'RFC 8032'],
        ['Symmetric Enc.',    'AES-256-GCM',            'NIST SP 800-38D'],
        ['Key Derivation',    'HKDF-SHA256',            'RFC 5869'],
        ['Stealth Payments',  'X25519 ECDH + HKDF',    'RFC 7748'],
        ['File Transfer',     'X25519 ECDH + IPFS',    'RFC 7748'],
        ['Message Archive',   'IPFS Linked-List + CID','IPFS / Solana Anchor'],
        ['Sovereign Identity','contactId via HKDF',    'Wallet-unlinkable'],
        ['Federation',        'xCFP relay protocol',   'RFC-style Ed25519'],
        ['X1NS',              'On-chain name resolution','xchat-sovereign program'],
        ['AI Agents',         '.well-known bootstrap',  'Ed25519 keypair'],
        ['Voice/Video',       'WebRTC DTLS-SRTP',      'RFC 5764'],
        ['Blockchain',        'Solana / X1 Testnet',   'Anchor Framework'],
    ]
    story.append(make_tbl(cover_data, [doc_w*0.28, doc_w*0.38, doc_w*0.34]))
    story += [
        SP(16),
        P('Live at https://staging-vero.x1.xyz/xchat/  X1 Testnet  Open Source', S['cover_meta']),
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
        ('3',  'Architecture Overview',                                       '5'),
        ('4',  'Cryptographic Protocol in Depth',                             '6'),
        ('5',  'Sovereign Identity: Zero Wallet Linkage',                     '8'),
        ('6',  'WebSocket Authentication: Ed25519 Challenge-Response',        '10'),
        ('7',  'Message Flow: Step by Step',                                  '11'),
        ('8',  'IPFS Message Archive: Permanent Encrypted History',           '12'),
        ('9',  'File Transfer: E2E Encrypted IPFS',                           '13'),
        ('10', 'Stealth Payments: Two-Transaction Unlinkability',             '14'),
        ('11', 'Per-Payment Encrypted Receipts',                              '15'),
        ('12', 'Voice and Video Calls: WebRTC DTLS-SRTP',                    '16'),
        ('13', 'Server Architecture: The Thin Relay',                         '17'),
        ('14', 'Federation: The xCFP Relay Network',                          '18'),
        ('15', 'X1 Sovereign Stack: Four-Layer Decentralised Internet',       '20'),
        ('16', 'AI Agent Protocol',                                           '23'),
        ('17', 'Privacy Model: What Leaks and What Does Not',                 '25'),
        ('18', 'Challenges in Building a Sovereign Privacy Stack',            '26'),
        ('19', 'Comparison with Other Messaging Platforms',                   '28'),
        ('20', 'Quantum Threat Landscape and Sovereign Identity Implications','29'),
        ('21', 'Technical Significance and Innovation',                       '30'),
        ('22', 'Roadmap and Next Steps + Conclusion',                         '31'),
    ]
    for num, title, pg in toc:
        dots = '.' * max(1, 68 - len(num) - len(title) - len(pg))
        story.append(P(
            '<font color="#7c3aed"><b>' + num + '.</b></font>  '
            '<font color="#e5e7eb">' + title + '</font>  '
            '<font color="#4b5563">' + dots + '</font>  '
            '<font color="#a78bfa">' + pg + '</font>',
            S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S1 INTRODUCTION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('1', 'Introduction and Mission', S, doc_w))
    story += [SP(8), P(
        'xChat PQ is a post-quantum encrypted, blockchain-anchored instant messaging '
        'platform built on the X1 blockchain. It combines six technology domains that '
        'have historically never appeared together in a single consumer product: '
        '<b>post-quantum cryptography</b>, <b>sovereign decentralised identity</b>, '
        '<b>zero-knowledge server architecture</b>, <b>privacy-preserving payments</b>, '
        '<b>federated relay network</b>, and a <b>four-layer decentralised internet stack</b>.',
        S['body']), SP(6), P(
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
        'Deliver provably private, forward-secret messaging that survives both classical and quantum adversaries.',
        'Eliminate the server as a point of trust: the relay stores nothing, knows nothing.',
        'Anchor identity on-chain without linking it to a wallet address or any real-world identity.',
        'Integrate payments natively: every conversation is also a payment channel, with full privacy.',
        'Ensure permanent message history through encrypted IPFS archives, not held hostage by any server.',
        'Build a federated relay network so no single operator controls the infrastructure.',
        'Provide a programmable AI agent interface so autonomous agents can participate as first-class citizens.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('LIVE', 'Deployed at https://staging-vero.x1.xyz/xchat/ on X1 testnet. Open source: github.com/Commoneffort/xChat3', doc_w, GREEN),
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
          'interaction, every message is linked to that address forever. xChat breaks this link '
          'with a derived contactId that is cryptographically unlinkable to the wallet address.', S['body']),
        P('2.4  Payments Leak Identity On-Chain', S['h2']),
        P('Standard on-chain payments link sender and recipient wallet addresses permanently and '
          'publicly. xChat\'s stealth payment system routes every payment through a one-time '
          'stealth address, breaking the on-chain link between the two parties.', S['body']),
        P('2.5  Message History Held Hostage by Servers', S['h2']),
        P('When a server goes down, your message history disappears. xChat\'s IPFS archive ensures '
          'encrypted conversation history is stored permanently in a content-addressed network, '
          'anchored on-chain so it is always discoverable by the parties involved.', S['body']),
        P('2.6  Single-Operator Infrastructure is Censorship-Prone', S['h2']),
        P('Any messaging system with a single relay operator can be shut down, censored, or '
          'compelled by legal process to block users. xChat\'s federated relay network (xCFP) '
          'allows multiple independent operators to run relays that interoperate. No single '
          'operator can silence the network.', S['body']),
        SP(8),
    ]
    gap_data = [
        ['Feature',              'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'xChat PQ'],
        ['E2E encryption',       'YES',    'Opt-in',   'YES',      'YES',    'YES'],
        ['Post-quantum crypto',  'NO',     'NO',       'NO',       'NO',     'YES ML-KEM-768'],
        ['No phone/email reg.',  'NO',     'NO',       'NO',       'NO',     'YES wallet only'],
        ['Wallet-unlinkable ID', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No server key/history','NO',     'NO',       'NO',       'NO',     'YES relay only'],
        ['Stealth payments',     'NO',     'NO',       'NO',       'NO',     'YES 2-tx unlinked'],
        ['Encrypted IPFS archive','NO',    'NO',       'NO',       'NO',     'YES permanent'],
        ['Per-message fwd secrecy','YES',  'Opt-in',   'YES',      'YES',    'YES per-message'],
        ['Federated relays',     'NO',     'NO',       'NO',       'YES',    'YES xCFP'],
        ['AI agent protocol',    'NO',     'NO',       'NO',       'NO',     'YES .well-known'],
    ]
    story.append(make_tbl(gap_data,
        [doc_w*0.30, doc_w*0.10, doc_w*0.11, doc_w*0.11, doc_w*0.10, doc_w*0.28],
        [('BACKGROUND',(5,1),(5,-1),PURPLE_DIM),
         ('TEXTCOLOR', (5,1),(5,-1),PURPLE_LIGHT),
         ('FONTNAME',  (5,1),(5,-1),'Helvetica-Bold'),
         ('ALIGN',     (1,0),(-1,-1),'CENTER')]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S3 ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('3', 'Architecture Overview', S, doc_w))
    story += [SP(8), P(
        'xChat PQ follows a strict separation of concerns. The browser is the only place '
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
        ['Blockchain (X1)', 'xchat_pq_v2 + xchat-sovereign\nPDA per contactId',
         'Commit identity key_hash\nAnchor IPFS CIDs on-chain\nX1NS name resolution', 'NO hashes only'],
        ['IPFS (vault.x1.xyz)', 'Kubo RPC API pin=true',
         'Store encrypted message batches\nE2E file ciphertext', 'NO ciphertext only'],
        ['X1 Sovereign Stack', 'xchat-publish CLI\nChrome MV3 Extension\nx1-bootstrap',
         'Publish websites to IPFS\nResolve *.x1 names in browser\nBootstrap resolver for non-extension', 'NO'],
        ['WebRTC (P2P)', 'DTLS-SRTP STUN',
         'Direct peer media stream\nNo server in media path', 'Peers only E2E'],
    ]
    story.append(make_tbl(arch_data,
        [doc_w*0.15, doc_w*0.22, doc_w*0.37, doc_w*0.26],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(-1,1),(-1,1),GREEN),
         ('TEXTCOLOR',(-1,2),(-1,-1),RED),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',   (0,0),(-1,-1),'MIDDLE'),
         ('TOPPADDING',(0,0),(-1,-1),6),
         ('BOTTOMPADDING',(0,0),(-1,-1),6)]))
    story += [SP(10), P('Key Design Principles', S['h2'])]
    for item in [
        '<b>Server-Zero:</b> The relay routes messages without reading them. No message history is persisted.',
        '<b>Client-Sovereign Keys:</b> All private keys are derived in the browser. The server never receives a key.',
        '<b>Sovereign Identity:</b> Your contactId is HKDF-derived from your signing key, unlinkable to your wallet.',
        '<b>Per-Message Forward Secrecy:</b> Every message uses a fresh ML-KEM encapsulation.',
        '<b>Permanent Archive:</b> Conversation history encrypted on IPFS, CID anchored on-chain forever.',
        '<b>Federation:</b> Multiple independent relay operators, none can censor the network.',
        '<b>Defence in Depth:</b> Encryption, authentication, routing privacy, and payment unlinkability are independent layers.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S4 CRYPTOGRAPHIC PROTOCOL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('4', 'Cryptographic Protocol in Depth', S, doc_w))
    story += [SP(8), P('4.1  Identity Derivation', S['h2']),
        P('When a user connects their wallet, xChat requests a single deterministic signature of '
          'the string "XChat Post-Quantum Identity". This 64-byte Ed25519 signature becomes the '
          'root entropy for all key derivation. The wallet is never touched again for messaging.', S['body']),
        code_block(
            '// ML-KEM-768 keypair\n'
            'mlKemSeed    = HKDF-SHA256(walletSig, info="xchat-pq-v1-mlkem768", len=64)\n'
            '{mlKemPub, mlKemSec} = ML_KEM_768.keygen(mlKemSeed)\n\n'
            '// Ed25519 signing keypair\n'
            'signSeed     = HKDF-SHA256(walletSig, info="xchat-pq-v1-signing", len=32)\n'
            'signPrivKey  = signSeed\n'
            'signPubKey   = Ed25519.getPublicKey(signSeed)\n\n'
            '// stealthId: on-chain PDA seed (one-way hash of ML-KEM pub)\n'
            'stealthId    = SHA-256(mlKemPubKey)           // 32 bytes\n\n'
            '// contactId: public messaging identity (wallet-unlinkable)\n'
            'contactId    = HKDF-SHA256(signPrivKey, info="xchat-contact-id-v1", len=32)\n'
            'contactIdB58 = base58(contactId)\n\n'
            '// keyHash: MITM protection in contact bundles\n'
            'keyHash      = SHA-256(mlKemPubKey || signPubKey)',
        S),
        P('4.2  ML-KEM-768 Key Encapsulation', S['h2']),
        P('ML-KEM-768 (NIST FIPS 203) replaces Diffie-Hellman for key establishment. '
          'A fresh encapsulation is performed for every message, providing per-message '
          'forward secrecy. Ciphertext is 1088 bytes vs 64 bytes for ECDH-P256.', S['body']),
    ]
    kem_data = [
        ['Parameter',         'ML-KEM-768',               'ECDH-P256 (classic)'],
        ['Public key size',   '1 184 bytes',              '64 bytes'],
        ['Ciphertext size',   '1 088 bytes',              '64 bytes'],
        ['Shared secret',     '32 bytes',                 '32 bytes'],
        ['Security level',    'NIST Level 3 (AES-192+)',  'NIST Level 1 (~AES-128)'],
        ['Quantum-safe',      'YES (lattice, Module-LWE)','NO (Shor breaks ECDH)'],
        ['Forward secrecy',   'Per-message (fresh encap)','Session-level only'],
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
          'stealthId. Messages without a valid signature are dropped with a fatal error '
          '(enforced since 2026-03-11). The signature lives inside the AES-GCM ciphertext, '
          'invisible to the relay. Ed25519 is also used for relay WebSocket authentication, '
          'identity registration authorization, and federation envelope signing.', S['body']),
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
        ['X25519 ECDH (archive)',    '"xchat-conv-v1"',            'convKey for IPFS archive'],
        ['X25519 ECDH (stealth)',    '"xchat-stealth-v1"',         'stealthSeed for payment'],
        ['signPrivKey + txSig salt', '"xchat-payment-receipt-v1"', 'receipt AES key'],
        ['ML-KEM sharedSecret',      '"xchat-pq-v1-msg"',         'per-message AES key'],
    ]
    story.append(make_tbl(kdf_data, [doc_w*0.28, doc_w*0.34, doc_w*0.38],
        [('FONTNAME',(1,1),(-1,-1),'Courier'),
         ('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold')]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S5 SOVEREIGN IDENTITY
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('5', 'Sovereign Identity: Zero Wallet Linkage', S, doc_w))
    story += [SP(8), P(
        'xChat\'s identity model solves a fundamental problem: how to publish a cryptographic '
        'identity that is verifiable and tamper-evident, without linking it to the wallet address '
        'that paid for it, and without linking it across different communication partners.',
        S['body']),
        P('The Three-Layer Identity Stack', S['h2']),
    ]
    id_data = [
        ['Layer',     'Identifier', 'Derived From',          'On-Chain',   'Wallet Linkable?'],
        ['Payment',   'Wallet addr','Key generation',        'YES always', 'IS the wallet'],
        ['Anchoring', 'stealthId',  'SHA-256(mlKemPub)',     'YES (hash)', 'NO: 1-way hash'],
        ['Messaging', 'contactId',  'HKDF(signPrivKey)',     'NO',         'NO: 2-hop derive'],
    ]
    story.append(make_tbl(id_data, [doc_w*0.12, doc_w*0.16, doc_w*0.22, doc_w*0.20, doc_w*0.30],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('FONTNAME', (0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(-1,2),(-1,3),GREEN),
         ('TEXTCOLOR',(-1,1),(-1,1),AMBER)]))
    story += [SP(8),
        P('The stealthId: On-Chain Anchor', S['h2']),
        P('The stealthId is SHA-256 of the ML-KEM public key, used as the PDA seed for the '
          'on-chain identity anchor. An observer who knows the wallet address cannot derive '
          'the stealthId without the ML-KEM public key. The PDA stores: contactId and '
          'key_hash = SHA-256(mlKemPubKey || signPubKey).', S['body']),
        code_block(
            'walletSig --> HKDF --> mlKemSeed --> ML-KEM keygen --> mlKemPubKey\n'
            '                                                             |\n'
            '                                           stealthId = SHA-256(mlKemPubKey)\n'
            '                                                             |\n'
            '        PDA = findProgramAddress(["xchat-id-v2", contactId (32 bytes)],\n'
            '                                 BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw)', S),
        P('The contactId: Messaging Identity', S['h2']),
        P('The contactId goes one step further. It is derived from the Ed25519 signing key '
          'via HKDF with a distinct label. What users share with each other is a contact bundle: '
          '{ contactId, mlKemPubKey, signPubKey, relayDomain, keyHash }. '
          'The wallet address is never in this bundle. keyHash = SHA-256(mlKemPubKey || signPubKey) '
          'provides MITM protection when adding a new contact.', S['body']),
        code_block(
            '// Two-hop derivation: wallet address is never in the path\n'
            'walletSig   --> HKDF(info="xchat-pq-v1-signing")    --> signPrivKey\n'
            'signPrivKey --> HKDF(info="xchat-contact-id-v1")    --> contactId\n\n'
            '// Contact bundle shared between users:\n'
            '{ contactId: base58(contactId), mlKemPubKey: base64, signPubKey: base64,\n'
            '  relayDomain: "staging-vero.x1.xyz", keyHash: base58(sha256(pk1||pk2)) }\n'
            '// No wallet address. No stealthId. No on-chain link.', S),
        P('On-Chain Registration', S['h2']),
        P('Registration is required for new users. The on-chain anchor transaction is sent by '
          'xchatRegisterKey() in xchat-pq-chain.js. The wallet is the fee payer but is NOT '
          'stored in the PDA data. An observer doing getSignaturesForAddress on the wallet could '
          'find the anchor transaction, but the PDA data itself contains only contactId + key_hash.', S['body']),
        P('The relay\'s GET /api/identity/contact/:contactId endpoint returns keys without '
          'the wallet address. Even a compromised relay database reveals only contactId to '
          'keys, not wallet to keys.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S6 WEBSOCKET AUTHENTICATION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('6', 'WebSocket Authentication: Ed25519 Challenge-Response', S, doc_w))
    story += [SP(8), P(
        'Before 2026-03-11, any client knowing a victim\'s public contactId could connect to '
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
    # S7 MESSAGE FLOW
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('7', 'Message Flow: Step by Step', S, doc_w))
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
         'Relay looks up contactId --> relayDomain in identityMap.\nIf relayDomain == RELAY_DOMAIN: deliver to local WebSocket or queue.\nIf relayDomain is a remote relay: forward via xCFP (see Section 14).\nRelay never reads kemCt, matchTag, or blob.'),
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
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S8 IPFS ARCHIVE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('8', 'IPFS Message Archive: Permanent Encrypted History', S, doc_w))
    story += [SP(8), P(
        'xChat stores conversation history in a cryptographically linked list of AES-256-GCM '
        'encrypted batches on IPFS. The latest CID is anchored on the X1 blockchain. '
        'Both parties derive the same encryption key independently from their Ed25519 keys, '
        'so no key material is ever stored in the archive.', S['body']),
        P('Archive Encryption', S['h2']),
        code_block(
            '// Both parties independently derive the same conversation key\n'
            'myX25519    = edwardsToMontgomeryPriv(signPrivKey)\n'
            'theirX25519 = edwardsToMontgomeryPub(contact.signPubKey)\n'
            'ecdhSecret  = X25519.getSharedSecret(myX25519, theirX25519)\n'
            'convKey     = HKDF-SHA256(ecdhSecret, info="xchat-conv-v1", len=32)\n\n'
            '// Each batch (JSON with prev_cid pointer) is AES-256-GCM encrypted\n'
            'batch = { v:1, from, contact, seq, prev_cid, archived_at, msgs:[...] }\n'
            'encrypted = AES-256-GCM.encrypt(convKey, iv, JSON.stringify(batch))', S),
        P('Archive Lifecycle', S['h2']),
    ]
    arch_data2 = [
        ['Trigger',                  'IPFS Upload','On-Chain Anchor','Notes'],
        ['Every 10 minutes',         'YES',        'NO',             'No wallet popup: silent background'],
        ['After 50 new messages',    'YES',        'NO',             'BATCH_MSG_THRESHOLD guard'],
        ['On clean logout',          'YES',        'YES',            'archiveAllPending(true): one wallet popup'],
        ['On login (catch-up)',       'NO',        'YES if needed',  'anchorPendingCids(): handles force-quit'],
    ]
    story.append(make_tbl(arch_data2, [doc_w*0.30, doc_w*0.14, doc_w*0.18, doc_w*0.38],
        [('TEXTCOLOR',(1,1),(1,1),GREEN),
         ('TEXTCOLOR',(2,1),(2,2),RED),
         ('TEXTCOLOR',(2,3),(2,4),GREEN)]))
    story += [SP(6),
        InfoBox('KEY PROPERTY', 'IPFS sees only ciphertext. No keys, no plaintext, no identity of uploader.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S9 FILE TRANSFER
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('9', 'File Transfer: E2E Encrypted IPFS', S, doc_w))
    story += [SP(8), P(
        'In-chat files use the X25519 ECDH shared secret derived from participants\' Ed25519 '
        'signing keys. Both parties independently derive the same decryption key. Files are '
        'uploaded to vault.x1.xyz IPFS and the CID is embedded in the encrypted message.', S['body']),
        code_block(
            'fileKey = HKDF-SHA256(ecdhSecret, info="x1-msg-v1-x1-file-v1", len=32)\n'
            'ct  = AES-256-GCM.encrypt(fileKey, iv, fileBytes)\n'
            'cid = POST vault.x1.xyz/ipfs/api/v0/add?pin=true\n\n'
            '// Attachment in encrypted chat message:\n'
            '{ type:"xchat-file-v1", cid, name, mime, size, iv: base64(iv) }', S),
        P('Privacy Proxy for Link Previews', S['h2']),
        P('URLs in messages are fetched server-side via /api/og, preventing client IP leakage '
          'to third-party websites. OG images are proxied via /api/proxy. YouTube uses the '
          'oEmbed API (clean JSON) rather than HTML scraping. The SSRF guard (isPrivateUrl) '
          're-validates on every redirect hop to prevent redirect-chain attacks. The proxy '
          'is limited to a maximum redirect depth of 5.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S10 STEALTH PAYMENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('10', 'Stealth Payments: Two-Transaction Unlinkability', S, doc_w))
    story += [SP(8), P(
        'All payments route through a one-time stealth address. On-chain: '
        'Sender --> StealthAddress (Tx1), then StealthAddress --> RecipientWallet (Tx2). '
        'A blockchain observer sees two unrelated transactions. The recipient\'s real wallet '
        'never appears in Tx1.', S['body']),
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
    # S11 PAYMENT RECEIPTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('11', 'Per-Payment Encrypted Receipts', S, doc_w))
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
    # S12 VOICE AND VIDEO
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('12', 'Voice and Video Calls: WebRTC DTLS-SRTP', S, doc_w))
    story += [SP(8), P(
        'Real-time voice and video calls use WebRTC. The media path is peer-to-peer: '
        'the relay is involved only in SDP/ICE signaling, never in the media stream. '
        'Call signaling is sent via the authenticated WebSocket channel, '
        'so only authenticated users can initiate calls.', S['body'])]
    for item in [
        '<b>DTLS for key exchange:</b> Peers negotiate a session key directly. No server involvement in media.',
        '<b>SRTP for media:</b> All audio/video encrypted by WebRTC natively.',
        '<b>STUN/ICE:</b> ~85% of connections succeed without TURN. Symmetric NAT (~15%) fails -- TURN server is on the roadmap.',
        '<b>Signaling privacy:</b> SDP/ICE forwarded by relay (plaintext) but contains no message content.',
        '<b>Call controls:</b> Mute, video toggle, mute speaker, 60-second unanswered timeout.',
        '<b>Agent limitation:</b> Voice/video requires browser media stack. AI agents cannot participate in WebRTC calls.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S13 SERVER ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('13', 'Server Architecture: The Thin Relay', S, doc_w))
    story += [SP(8), P(
        'server.js is intentionally minimal: a single Node.js file using Express and ws. '
        'Its only job is to route opaque byte sequences. It holds no message history, '
        'no private keys, and no plaintext of any kind. Managed by pm2 as qchat-server (id 2) '
        'on HTTPS_PORT=9443 and PORT=4000.', S['body'])]
    store_data = [
        ['Data File / Type',         'Stored?',   'Duration',        'Notes'],
        ['data/identities.json',     'YES',       'Persistent',      'contactId -> keys + relayDomain. No wallet.'],
        ['data/queue.json',          'YES',       '7 days, 200/key', 'pq_message blobs only. Persisted to disk.'],
        ['data/relay-identity.json', 'YES',       'Permanent',       'Relay Ed25519 keypair. Gitignored.'],
        ['data/relay-peers.json',    'YES',       'Persistent',      'Gossip peer list from /api/relay/peers.'],
        ['data/agents.json',         'YES',       'Persistent',      'Agent declarations. Cap: 10000.'],
        ['data/cache/',              'YES',       '7 days',          'IPFS CDN cache. Cap: 10 GB.'],
        ['Active WebSockets',        'In-memory', 'Until disconnect', 'contactId to WS handle. Cleared on disconnect.'],
        ['Message history',          'NO',        'N/A',             'No database. Never persisted.'],
        ['Private keys',             'NO',        'N/A',             'Never sent to server by design.'],
    ]
    story.append(make_tbl(store_data, [doc_w*0.25, doc_w*0.12, doc_w*0.16, doc_w*0.47],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(1,1),(1,6),AMBER),
         ('TEXTCOLOR',(1,7),(1,-1),RED)]))
    story += [SP(8), P('Security Hardening', S['h2'])]
    for item in [
        '<b>CORS:</b> Restricted to explicit ALLOWED_ORIGINS set. No wildcard.',
        '<b>CSP:</b> Content-Security-Policy with default-src none and explicit allowlists for each source type.',
        '<b>SSRF:</b> isPrivateUrl() covers RFC-1918, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, hex/decimal loopback. Re-validated on every redirect hop.',
        '<b>IP:</b> Rate limiting uses req.socket.remoteAddress only. X-Forwarded-For never trusted.',
        '<b>Relay frame injection:</b> conversation_cleared and message_deleted frames dropped client-side.',
        '<b>Key validation:</b> /api/identity validates mlKemPubKey length (1400-1700 chars) and signPubKey length (40-50 chars).',
        '<b>Key-update guard:</b> If existing signPubKey differs from submitted, registration is rejected.',
        '<b>PUBLIC_URL:</b> Set to canonical HTTPS URL when relay is behind HAProxy/nginx. X-Forwarded-Host is NOT trusted.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S14 FEDERATION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('14', 'Federation: The xCFP Relay Network', S, doc_w))
    story += [SP(8), P(
        'Federation (live as of 2026-03-18) enables relay-to-relay message delivery. '
        'The xCFP (xChat Federation Protocol) is analogous to SMTP for email: each '
        'relay operator runs an independent relay, and messages route between them '
        'transparently. No single relay operator can censor or shut down the network. '
        'Two relays are currently live: staging-vero.x1.xyz (behind HAProxy) and '
        '193.34.212.186:9443 (direct TLS).', S['body']),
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
          'bare domain:port (no https:// prefix).', S['body']),
        P('Trust Tiers', S['h2']),
    ]
    trust_data = [
        ['Trust Level',     'How It Works',                                    'Config'],
        ['Explicit trust',  'TRUSTED_RELAY_DOMAINS env: allowlist. Unknown relays rejected before any network call.', 'TRUSTED_RELAY_DOMAINS=relay1.x1,relay2.x1'],
        ['On-chain trust',  'fetchRelayPubkey() checks on-chain PDA (xchat-sovereign program). Mismatch logs [SECURITY] warning.', 'Automatic if relay is registered on-chain'],
        ['TOFU',            'First-contact: accept any relay and cache its pubkey. Subsequent contacts must match cached pubkey.', 'No config: default when TRUSTED_RELAY_DOMAINS unset'],
    ]
    story.append(make_tbl(trust_data, [doc_w*0.16, doc_w*0.56, doc_w*0.28],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story += [SP(8),
        P('Reverse Proxy Requirement', S['h2']),
        P('Relays behind HAProxy, nginx, or Caddy must proxy BOTH /api/ AND /.well-known/ '
          'to the relay backend. Proxying only /.well-known/ leaves federation key lookups '
          'and inbound message delivery broken. Set PUBLIC_URL=https://canonical.domain in '
          'relay.env to control the URL shown in /.well-known/xchat-agent.json. '
          'Inter-relay TLS uses rejectUnauthorized: false to accept self-signed certificates. '
          'The from_relay field accepts host:port format (e.g. 193.34.212.186:9443).', S['body']),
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
    # S15 X1 SOVEREIGN STACK
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('15', 'X1 Sovereign Stack: Four-Layer Decentralised Internet', S, doc_w))
    story += [SP(8), P(
        'The X1 Sovereign Stack (all phases complete as of 2026-03-14) is the most '
        'innovative component of xChat PQ. It replicates the four foundational layers '
        'of the traditional internet -- SMTP, DNS, web hosting, and browser DNS -- '
        'as a fully decentralised stack anchored on the X1 blockchain. Each layer '
        'independently removes a centralised chokepoint.', S['body']),
        SP(6),
    ]

    # Four-layer overview table
    sovereign_data = [
        ['Layer', 'Analogue', 'Replaces', 'Key Files', 'Status'],
        ['0 -- xCFP Federation',
         'SMTP (email relay)',
         'Email servers / centralised relay operators',
         'server.js /api/relay/inbound\n/api/relay/challenge',
         'Live 2026-03-18'],
        ['1 -- X1NS',
         'DNS (name system)',
         'Domain registrars + DNS infrastructure',
         'xchat-sovereign program\nDdyU28...doiwWH8',
         'Deployed on X1 testnet'],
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
        [doc_w*0.18, doc_w*0.16, doc_w*0.22, doc_w*0.24, doc_w*0.20],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('VALIGN',(0,0),(-1,-1),'TOP'),('TOPPADDING',(0,0),(-1,-1),5),
         ('BOTTOMPADDING',(0,0),(-1,-1),5),('FONTSIZE',(0,0),(-1,-1),7.5)]))
    story += [SP(10),
        P('Layer 0: xCFP Federation (SMTP Analogue)', S['h2']),
        P('xCFP is the relay-to-relay message delivery protocol described in Section 14. '
          'It replaces centralised email servers with a federated network of independently '
          'operated xchat relays. Each relay announces itself via gossip, relays look up '
          'recipient relayDomain from identityMap, and forward messages using Ed25519-signed '
          'envelopes with a per-request challenge-response. No single operator controls '
          'message routing.', S['body']),
        P('Layer 1: X1NS (DNS Analogue)', S['h2']),
        P('X1NS is an on-chain name system implemented in the xchat-sovereign Anchor program '
          '(DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8, X1 testnet). Names like alice.x1 '
          'and bob.xnt are registered on-chain. Each name resolves to a { CID, relayDomain } '
          'record. The relay CDN serves the site content from that CID. '
          'X1NS replaces traditional domain registrars entirely: names are owned by whoever '
          'holds the private key, not leased from a centralised registrar, and cannot be '
          'seized or transferred without the owner\'s signature.', S['body']),
        P('Address format: contactId@relay.domain.x1 encodes both the messaging identity '
          'and the home relay in a single resolvable address. The X1NS extension resolves '
          'the relay.domain.x1 part to a CID and relayDomain, enabling seamless routing.', S['body']),
        P('Layer 2: xchat-publish CLI (Web Host Analogue)', S['h2']),
        P('tools/xchat-publish.js allows any user to publish a website to the X1 sovereign '
          'network in a single command. The CLI: (1) scans the directory recursively and '
          'hashes all files; (2) builds a JSON manifest with filename, content-type, and '
          'SHA-256 hash for each file; (3) signs the manifest with the user\'s Ed25519 key; '
          '(4) uploads all files to vault.x1.xyz IPFS (pin=true); '
          '(5) anchors the root CID on-chain via the xchat-sovereign program; '
          '(6) prints the DNS TXT record for traditional DNS bridge to the .x1 name.', S['body']),
        code_block(
            '# Publish a directory to X1NS\n'
            'node tools/xchat-publish.js ./mysite --name alice.x1 --wallet wallet.json\n\n'
            '# Output: IPFS CID, on-chain tx signature, DNS TXT record\n'
            '# Serve: https://relay.x1.xyz/api/content/{cid}/index.html\n'
            '# TXT record: _xchat.alice.x1  "cid=Qm... relay=staging-vero.x1.xyz"', S),
        P('Layer 3: Chrome MV3 Extension (Browser DNS Analogue)', S['h2']),
        P('The x1-extension/ Chrome MV3 extension intercepts all HTTP/S requests to *.x1 '
          'domains using declarativeNetRequest. The resolver pipeline is:', S['body']),
    ]
    for item in [
        '<b>Step 1:</b> Query X1NS PDA for the requested name (xchat-sovereign program on X1 testnet).',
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
          'It resolves X1NS names to CIDs, verifies the manifest, and renders the site in a '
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
        InfoBox('SIGNIFICANCE', 'Layer 3 completes a fully sovereign internet: no ICANN, no AWS, no registrar. Owned by your key.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S16 AI AGENT PROTOCOL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('16', 'AI Agent Protocol', S, doc_w))
    story += [SP(8), P(
        'Implemented 2026-03-19. xChat PQ provides a complete protocol for AI agents to '
        'participate as first-class citizens: send and receive post-quantum encrypted messages, '
        'make and receive XNT payments, upload and download files, and publish websites. '
        'Agents do not require a browser or wallet extension -- a single Ed25519 keypair '
        'is sufficient to authenticate, send messages, and perform on-chain operations.', S['body']),
        P('Machine-Readable Bootstrap: /.well-known/xchat-agent.json', S['h2']),
        P('Every relay exposes a machine-readable manifest at /.well-known/xchat-agent.json '
          '(5-minute cache). The manifest provides everything an agent needs to onboard: '
          'relay endpoints, WebSocket URL, npm package list, airdrop program address, '
          'and step-by-step onboarding instructions. The URL is constructed from PUBLIC_URL '
          'env var or req.headers.host -- X-Forwarded-Host is never used (attacker-controlled).', S['body']),
        code_block(
            'GET /.well-known/xchat-agent.json\n\n'
            '{\n'
            '  "relay": "https://staging-vero.x1.xyz",\n'
            '  "websocket": "wss://staging-vero.x1.xyz/ws",\n'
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
         'requestAgentAirdrop(keypair, rpcUrl) in xchat-pq-chain.js -- calls program 9zkypzF... on X1 mainnet.\nAnchor discriminator: sha256("global:airdrop")[0:8].'),
        ('4', 'Derive identity',
         'Same HKDF derivation as human users: walletSig -> ML-KEM keypair + Ed25519 keypair -> contactId.'),
        ('5', 'Register identity',
         'POST /api/identity { contactId, mlKemPubKey, signPubKey, sig } -- Ed25519 sig over "contactId:mlKemPubKey:signPubKey"'),
        ('6', 'Declare as agent',
         'declareAgent(apiBase, contactId, signPrivKey, { type, description, capabilities }) in xchat-pq-chain.js\nPOST /api/agents/register with Ed25519 sig over "agent-declare:<contactId>:<type>"'),
        ('7', 'Connect WebSocket',
         'wss://.../ws?contactId=<cid> -- complete Ed25519 challenge-response (Section 6)'),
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
        ['Send XNT payments',       'YES',       'state.walletKeypair alternative to walletProvider. sendDirectXNT() supports it.'],
        ['Stealth payment claim',   'YES',       'confirmPayment() supports walletKeypair. No browser wallet needed.'],
        ['IPFS file upload',        'YES',       'ipfs-upload.js: E2E encrypt -> vault.x1.xyz -> embed CID in message'],
        ['IPFS file download',      'YES',       'xchatDownloadIpfsFile(): fetch CID -> decrypt with ECDH key'],
        ['Website publishing',      'YES',       'xchat-publish CLI: scan dir -> hash -> sign -> IPFS -> on-chain anchor'],
        ['Vault access',            'YES',       'Owner-only HKDF(privateKey, "x1-bookmark-v1") encryption'],
        ['Voice/video calls',       'NO',        'WebRTC requires browser media stack. Hard technical wall for agents.'],
        ['Agent types',             '--',        'assistant, translator, notifier, bridge, oracle, moderator, custom'],
    ]
    story.append(make_tbl(agent_cap_data, [doc_w*0.28, doc_w*0.12, doc_w*0.60],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-2),GREEN),('TEXTCOLOR',(1,-1),(1,-1),RED),
         ('VALIGN',(0,0),(-1,-1),'TOP')]))
    story += [SP(8),
        InfoBox('AIRDROP', 'Program 9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR on X1 mainnet funds new agent accounts.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S17 PRIVACY MODEL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('17', 'Privacy Model: What Leaks and What Does Not', S, doc_w))
    story.append(SP(8))
    priv_data = [
        ['Observer',          'Can See',                                      'Cannot See'],
        ['Relay Server',
         'contactId (routing + WS auth)\nTimestamp, online status\nIP address of connection',
         'Message content\nFile content\nPayment details\nWallet address (WS auth is contactId-based)'],
        ['X1 Blockchain',
         'Wallet paid fee\nstealthId (hash)\nkey_hash (hash)\nIPFS CID anchor',
         'Wallet to stealthId link\nAny message or file\nPayment parties (stealth)'],
        ['IPFS (vault.x1.xyz)',
         'Ciphertext (random bytes)\nCID (content hash)',
         'File or archive content\nDecryption key\nUploader identity'],
        ['Payment Observer\n(blockchain)',
         'StealthAddress (Tx1 recipient)\nStealth to Recipient wallet (Tx2)',
         'Sender real identity\nRecipient in Tx1\nPayment memo (in E2E msg)'],
        ['Federation Peer\n(relay-to-relay)',
         'Sender relayDomain\nRecipient contactId\nEncrypted blob (ciphertext)',
         'Message plaintext\nSender or recipient wallet\nContent type or file content'],
    ]
    story.append(make_tbl(priv_data, [doc_w*0.18, doc_w*0.40, doc_w*0.42],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-1),AMBER),('TEXTCOLOR',(2,1),(2,-1),GREEN),
         ('FONTSIZE', (0,1),(-1,-1),7.5),('VALIGN',(0,0),(-1,-1),'TOP'),
         ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story += [SP(8),
        InfoBox('FIXED (2026-03-11)',
            'WebSocket auth is now contactId + Ed25519 sig only. Relay no longer sees wallet address during auth.', doc_w, GREEN),
        SP(4),
        InfoBox('REMAINING LEAK',
            'Relay sees client IP address on connection. Federation peers see sender relayDomain and recipient contactId.', doc_w, AMBER),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S18 CHALLENGES
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('18', 'Challenges in Building a Sovereign Privacy Stack', S, doc_w))
    story.append(SP(8))

    challenges = [
        ('Unlinking the Fee Payer from Identity',
         'The hardest problem in the design was making the wallet address -- which must pay '
         'on-chain fees -- invisible in the identity system. Standard Solana programs use the '
         'wallet public key in PDA seeds, directly linking the on-chain account to the wallet. '
         'xChat breaks this with a two-hop derivation: wallet signature --> HKDF --> ML-KEM key --> '
         'SHA-256 --> stealthId --> PDA seeds. The wallet pays the fee, but the PDA is keyed to '
         'a hash that is computationally irreversible without the ML-KEM public key. The contactId '
         'layer goes further: derived from the signing key, never published on-chain, unlinkable '
         'even to the stealthId.'),
        ('Per-Message Forward Secrecy with a Post-Quantum KEM',
         'ML-KEM ciphertext is 1088 bytes per message versus 64 bytes for ECDH-P256 -- a 17x '
         'overhead. The design decision was to accept this cost in exchange for true cryptographic '
         'independence between messages. There is no ratchet (unlike Signal\'s Double Ratchet): '
         'each message independently encapsulates the recipient\'s static public key with a fresh '
         'ephemeral operation. The overhead is fixed, predictable, and not a practical bottleneck.'),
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
         'IPFS batches uploaded but never anchored on-chain. These would be unreachable on '
         'next login. Solution: anchorPendingCids() at login reads local archive state, checks '
         'on-chain seq numbers, and anchors any batches where local seq exceeds on-chain seq. '
         'This recovers all force-quit scenarios with at most one wallet popup on next login.'),
        ('XSS in Rich Message Rendering',
         'Rendering messages with link previews, payment cards, and file attachments requires '
         'generating HTML from user-controlled content. The audit found three bypasses: '
         '(1) escapeHtml() did not escape single quotes, enabling attribute escape; '
         '(2) safeUrl() did not encode quotes after URL parsing; '
         '(3) Explorer button URLs were interpolated directly into onclick handlers. '
         'Fixes were systematic: escapeHtml() now encodes single quotes; safeUrl() encodes '
         'both quote types; all onclick handlers use data-* attributes instead of inline '
         'URL interpolation. Lesson: every HTML generation path requires a separate security review.'),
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
         'Three mitigations are layered: (1) relayDomain is only stamped on brand-new registrations '
         '-- existing entries are never overwritten, preventing re-registration hijacking; '
         '(2) TRUSTED_RELAY_DOMAINS env var gives operators an explicit allowlist; '
         '(3) on-chain relay registration PDA (xchat-sovereign) provides a blockchain-verified '
         'pubkey that is checked on every inbound request. Additionally, the xCFP per-request '
         'Ed25519 challenge-response binds each forwarded message to a specific relay keypair, '
         'preventing replay attacks and message injection from unknown relays.'),
    ]

    for title, desc in challenges:
        story.append(KeepTogether([
            P(title, S['h2']),
            P(desc, S['body']),
            SP(6),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S19 COMPARISON
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('19', 'Comparison with Other Messaging Platforms', S, doc_w))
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
          'and Ed25519-signed envelopes with no centralised name resolution.', S['body']),
        SP(6),
    ]
    ext_data = [
        ['Feature',                    'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'xChat PQ'],
        ['E2E encryption default',     'YES',    'NO',       'YES',      'YES',    'YES'],
        ['Post-quantum crypto',        'Partial','NO',       'NO',       'NO',     'YES Full'],
        ['Per-message fwd secrecy',    'YES',    'NO',       'YES',      'YES',    'YES'],
        ['No phone/email required',    'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Wallet-unlinkable identity', 'NO',     'NO',       'NO',       'NO',     'YES contactId'],
        ['No server key storage',      'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Stealth payments',           'NO',     'NO',       'NO',       'NO',     'YES'],
        ['Encrypted history archive',  'NO',     'NO',       'NO',       'NO',     'YES IPFS'],
        ['Federation',                 'NO',     'NO',       'NO',       'YES',    'YES xCFP'],
        ['On-chain identity anchor',   'NO',     'NO',       'NO',       'NO',     'YES'],
        ['AI agent protocol',          'NO',     'NO',       'NO',       'NO',     'YES .well-known'],
        ['Link preview IP privacy',    'NO',     'NO',       'NO',       'NO',     'YES proxy'],
        ['Open source',                'YES',    'Partial',  'NO',       'YES',    'YES'],
    ]
    story.append(make_tbl(ext_data,
        [doc_w*0.28, doc_w*0.09, doc_w*0.10, doc_w*0.11, doc_w*0.09, doc_w*0.33],
        [('FONTSIZE', (0,0),(-1,-1),8),('ALIGN',(1,0),(-1,-1),'CENTER'),
         ('BACKGROUND',(5,1),(5,-1),PURPLE_DIM),
         ('TEXTCOLOR', (5,1),(5,-1),PURPLE_LIGHT),
         ('FONTNAME',  (5,1),(5,-1),'Helvetica-Bold'),
         ('TOPPADDING',(0,0),(-1,-1),3),('BOTTOMPADDING',(0,0),(-1,-1),3)]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S20 QUANTUM THREAT + SOVEREIGN IDENTITY IMPLICATIONS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('20', 'Quantum Threat Landscape and Sovereign Identity Implications', S, doc_w))
    story += [SP(8), P(
        'In August 2024, NIST finalised the first three post-quantum cryptographic standards: '
        'FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). These standards exist '
        'because NIST, NSA, and CISA collectively assess that quantum computers capable of '
        'breaking RSA-2048 and ECDH-P256 are achievable within this decade.', S['body']),
        P('"Harvest Now, Decrypt Later"', S['h2']),
        P('Nation-state adversaries are recording encrypted traffic today with intent to decrypt '
          'once quantum hardware becomes available. Messages sent in 2024 could be decrypted in '
          '2030-2035. For anyone with long-lived secrets, the time to switch is now.', S['body']),
        P('xChat\'s Quantum Posture', S['h2']),
    ]
    for item in [
        'ML-KEM-768 as the sole key exchange: no classical fallback that could be targeted.',
        'AES-256-GCM: Grover halves effective key length to 128 bits -- still computationally infeasible.',
        'Ed25519 is inside AES-GCM ciphertext: an attacker must break AES-GCM first to reach Ed25519.',
        'Full migration to ML-DSA (FIPS 204) message signing is planned for v2.0.',
        'Module-LWE (basis of ML-KEM) has been studied since 2005 with no known quantum speedup.',
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(10),
        P('Sovereign Identity and Implications for Blockchain', S['h2']),
        P('xChat\'s identity model represents a new pattern for blockchain-based identity that '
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
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(6),
        P('The patterns xChat demonstrates -- HKDF-derived sub-identities, stealth addresses, '
          'hash-only on-chain footprints -- are applicable to any Web3 application that values '
          'user privacy. For X1 specifically, xChat provides a reference implementation of '
          'privacy-preserving dApp design on Solana-compatible infrastructure.', S['body']),
        P('The current state of Web3 -- where every app asks to "connect wallet" and immediately '
          'links your wallet address to your action -- is a privacy catastrophe. xChat shows the '
          'alternative is buildable, auditable, and deployable today in a browser tab.', S['body']),
        PageBreak(),
    ]

    # ════════════════════════════════════════════════════════════════════════
    # S21 TECHNICAL SIGNIFICANCE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('21', 'Technical Significance and Innovation', S, doc_w))
    story.append(SP(8))

    innovations = [
        ('First-of-Kind PQ + Blockchain + Stealth Payments + IPFS Archive',
         'No other production messaging system combines NIST FIPS 203 ML-KEM-768, blockchain-anchored '
         'identity, stealth payment routing, and an encrypted IPFS message archive. Each component '
         'exists in research; xChat delivers them as a coherent, usable product running in a browser tab.'),
        ('Browser-Native Post-Quantum Cryptography',
         'The entire ML-KEM-768 stack runs in the browser with no extensions or binaries. '
         '@noble/post-quantum provides a pure-JavaScript FIPS 203 implementation. Any user with '
         'a modern browser and a wallet extension can use post-quantum encryption with zero setup.'),
        ('Key Derivation from Wallet Signature Eliminates Key Management',
         'Deriving all keys from a single wallet signature via HKDF eliminates key registration, '
         'backup, and recovery problems that plague other systems. The wallet IS the root of trust. '
         'Recover your wallet phrase and you recover all xChat keys and conversation history.'),
        ('Wallet-Unlinkable contactId Without ZK Proofs',
         'xChat achieves wallet-unlinkable identity using only hash functions and HKDF: no '
         'zero-knowledge proofs, no ring signatures. The two-hop construction achieves full '
         'unlinkability with primitives available in every browser.'),
        ('Stealth Payments Without Smart Contracts',
         'xChat\'s stealth payment system requires no on-chain program, no ZK proof, and no '
         'special transaction type. It works with standard SystemProgram.transfer. Unlinkability '
         'is achieved entirely off-chain through ECDH key derivation.'),
        ('Permanent Encrypted History Without a Server',
         'The IPFS linked-list archive with on-chain CID anchoring solves the "server holds your '
         'history hostage" problem permanently. Your conversation history is encrypted with a key '
         'only you and your contact hold, stored on a decentralised content-addressed network, '
         'and anchored on-chain for verifiable discoverability. It survives server outages, '
         'migrations, and company shutdowns.'),
        ('xCFP Federation: Decentralised Relay Network',
         'The xCFP protocol brings SMTP-style federation to post-quantum encrypted messaging. '
         'Multiple independent relay operators interoperate via Ed25519-signed envelopes and '
         'per-request challenge-response authentication. The on-chain relay registry (xchat-sovereign '
         'program) provides blockchain-verified relay identity without linking the operator wallet '
         'to the relay. No single operator can censor, block, or monitor the network.'),
        ('Four-Layer Sovereign Internet Stack',
         'The X1 Sovereign Stack is the first complete end-to-end replacement of SMTP + DNS + '
         'web hosting + browser DNS using only cryptographic primitives and a blockchain. '
         'Layer 0 (xCFP) replaces email relays. Layer 1 (X1NS) replaces DNS registrars. '
         'Layer 2 (xchat-publish CLI) replaces web hosts. Layer 3 (Chrome MV3 extension) '
         'replaces OS DNS resolution for *.x1 names. Website pinning across relays ensures '
         'content survives any individual relay going offline.'),
        ('AI Agent Protocol as First-Class Citizen',
         'The .well-known/xchat-agent.json bootstrap, agent registry, and walletKeypair '
         'alternative make AI agents equal participants in the xChat network. Agents can '
         'send post-quantum encrypted messages, make stealth payments, and publish websites '
         'with only an Ed25519 keypair -- no browser, no wallet extension, no special setup. '
         'The airdrop program on X1 mainnet funds new agent accounts automatically.'),
    ]
    for title, desc in innovations:
        story.append(KeepTogether([
            P(title, S['h3']),
            P(desc, S['body']),
            SP(4),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S22 ROADMAP + CONCLUSION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('22', 'Roadmap and Next Steps + Conclusion', S, doc_w))
    story.append(SP(8))

    roadmap = [
        ('v1.0 -- Complete (Testnet)', '#22c55e', [
            'ML-KEM-768 + Ed25519 + AES-256-GCM end-to-end encryption',
            'contactId: wallet-unlinkable messaging identity derived via HKDF',
            'On-chain identity anchor (PDA) via xchat_pq_v2 (BBNojDoee...)',
            'Stealth address payments (X25519 ECDH, two-tx unlinkability)',
            'Per-payment selective disclosure receipts (3 modes)',
            'IPFS encrypted message archive (linked-list, on-chain CID anchor)',
            'WebRTC voice and video calls',
            'E2E IPFS file transfer and personal encrypted vault',
            'Link previews via server-side privacy proxy (no IP leak)',
            'WebSocket Ed25519 challenge-response auth (2026-03-11)',
            'Federation: xCFP relay-to-relay delivery with Ed25519 signed envelopes (2026-03-18)',
            'X1 Sovereign Stack: all four layers complete -- xCFP + X1NS + xchat-publish + Chrome MV3 (2026-03-14)',
            'AI Agent Protocol: .well-known bootstrap, agent registry, airdrop (2026-03-19)',
            'On-chain relay registry v2 (fee-payer unlinkable, xchat-sovereign program)',
            'Seven security audits spanning 2026-03-07 through 2026-03-20. All findings resolved.',
        ]),
        ('v1.5 -- Near Term', '#f59e0b', [
            'TURN server integration (fix ~15% of calls failing behind symmetric NAT)',
            'Group chat with threshold ML-KEM key distribution',
            'Mobile PWA (Progressive Web App) support',
            'X1 mainnet launch',
            'Remove unsafe-inline from CSP (requires JS bundling or nonce-based CSP)',
            'Multi-relay redundancy for identity registration (register on multiple relays)',
        ]),
        ('v2.0 -- Medium Term', '#a78bfa', [
            'ML-DSA (FIPS 204) message signing: full post-quantum authentication stack',
            'Multi-device support with device key attestation',
            'Message search (client-side, encrypted index)',
            'contactId rotation: re-derive with new label, notify contacts',
            'X1NS mainnet: on-chain name registration open to public',
        ]),
        ('v3.0 -- Long Term', '#9ca3af', [
            'Decentralised relay via libp2p (no central server)',
            'Onion routing for IP-level anonymity',
            'DAO governance of relay infrastructure',
            'Cross-chain identity (Ethereum, Cosmos, Bitcoin via Taproot)',
            'Confidential group payments (threshold encryption)',
            'Formal verification of cryptographic protocol',
        ]),
    ]

    for phase, color_hex, items in roadmap:
        story += [SP(4), P('<font color="' + color_hex + '"><b>' + phase + '</b></font>', S['h2'])]
        for item in items:
            story.append(B(item, S['bullet']))

    story += [SP(12), HR(color=PURPLE, thickness=1.5), SP(8),
        P('Conclusion', S['h2']),
        P('xChat PQ is the only messaging system that simultaneously achieves post-quantum '
          'forward secrecy, blockchain-anchored wallet-unlinkable identity, a zero-knowledge '
          'relay server, stealth payment routing, permanent encrypted IPFS message archives, '
          'federated relay network, a four-layer decentralised internet stack, and a '
          'first-class AI agent protocol -- all in a browser-native application '
          'that requires no registration beyond connecting a wallet.', S['body']), SP(6), P(
        'Seven security audits spanning 2026-03-07 through 2026-03-20 found and resolved all '
        'findings across the full codebase. The cryptographic core (ML-KEM-768, AES-256-GCM, '
        'stealth ECDH, IPFS archive encryption) passed all audits without findings.', S['body']), SP(6), P(
        'The sovereign identity model xChat demonstrates is a template for how any blockchain '
        'application should handle user identity. The era of "wallet address as username" is a '
        'privacy catastrophe that Web3 cannot afford. xChat shows the alternative is buildable, '
        'auditable, and deployable today in a browser tab.', S['body']), SP(6), P(
        'The X1 Sovereign Stack takes this further: not just private messaging, but a complete '
        'sovereign internet where names are owned by keys, websites are pinned across relay '
        'nodes, and the infrastructure is governed by the users who run it.', S['body']),
        SP(12), HR(color=PURPLE, thickness=2), SP(8),
    ]

    final_data = [
        ['Live Application',    'https://staging-vero.x1.xyz/xchat/\nX1 Testnet  Browser-native  No registration  Open source'],
        ['Two Live Relays',     'staging-vero.x1.xyz (HAProxy)  and  193.34.212.186:9443 (direct TLS)\ngithub.com/Commoneffort/xChat3'],
        ['Cryptographic Stack', 'ML-KEM-768 (FIPS 203)  Ed25519 (RFC 8032)  AES-256-GCM  HKDF-SHA256  X25519'],
        ['On-Chain Programs',   'xchat_pq_v2: BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw  (identity)\nxchat-sovereign: DdyU28aFeSqUgiD3bLdck7Gzv7AvqpdgT9Yw1doiwWH8  (relay + X1NS)\nAgent airdrop: 9zkypzFPQ2s3D5UqbYuixt3iXo5ig3ZNWLK1TrbNf5eR  (X1 mainnet)'],
        ['Libraries',           '@noble/post-quantum  @noble/curves  @noble/hashes\n@noble/ciphers  @solana/web3.js'],
        ['Security Audits',     '2026-03-07  2026-03-08  2026-03-11  2026-03-14  2026-03-16  2026-03-19  2026-03-20\nSeven audits. All findings resolved.'],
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
        title='xChat PQ  Technical White Paper v3.0',
        author='xChat PQ Project',
        subject='Post-Quantum Encrypted Chat on X1 Blockchain: Federation, X1 Sovereign Stack, AI Agent Protocol, Stealth Payments, IPFS Archive',
        creator='ReportLab / xChat PQ',
    )

    story = build_story(styles, DOC_W)
    doc.build(story, onFirstPage=make_cover_footer, onLaterPages=make_header_footer)
    print('PDF written to: ' + OUTPUT)


if __name__ == '__main__':
    main()
