#!/usr/bin/env python3
"""
xChat PQ — Technical White Paper PDF Generator
Uses ReportLab to produce a polished, multi-section PDF.
Version 2.0 — updated 2026-03-11 to reflect contactId system, IPFS archive,
stealth payments, full privacy stack, sovereign identity, and challenges.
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
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.0*cm, 'TECHNICAL WHITE PAPER v2.0')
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
        SP(30),
        P('TECHNICAL WHITE PAPER', S['cover_meta']),
        P('Version 2.0  ' + datetime.date.today().strftime('%B %Y'), S['cover_meta']),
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
        ['Voice/Video',       'WebRTC DTLS-SRTP',      'RFC 5764'],
        ['Blockchain',        'Solana / X1 Testnet',   'Anchor Framework'],
    ]
    story.append(make_tbl(cover_data, [doc_w*0.28, doc_w*0.38, doc_w*0.34]))
    story += [
        SP(16),
        P('Live at https://193.34.212.186:9443  X1 Testnet  Open Source', S['cover_meta']),
        PageBreak(),
    ]

    # ════════════════════════════════════════════════════════════════════════
    # TABLE OF CONTENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(P('Table of Contents', S['h1']))
    story.append(HR(color=PURPLE, thickness=1.5, spaceB=8, spaceA=8))

    toc = [
        ('1',  'Introduction and Mission',                          '3'),
        ('2',  'The Problem with Current Messaging Platforms',      '4'),
        ('3',  'Architecture Overview',                             '5'),
        ('4',  'Cryptographic Protocol in Depth',                   '6'),
        ('5',  'Sovereign Identity: Zero Wallet Linkage',           '8'),
        ('6',  'Message Flow: Step by Step',                        '10'),
        ('7',  'IPFS Message Archive: Permanent Encrypted History', '11'),
        ('8',  'File Transfer: E2E Encrypted IPFS',                 '12'),
        ('9',  'Stealth Payments: Two-Transaction Unlinkability',   '13'),
        ('10', 'Per-Payment Encrypted Receipts',                    '14'),
        ('11', 'Voice and Video Calls: WebRTC DTLS-SRTP',           '15'),
        ('12', 'Server Architecture: The Thin Relay',               '16'),
        ('13', 'Privacy Model: What Leaks and What Does Not',       '17'),
        ('14', 'Challenges in Building a Sovereign Privacy Stack',  '18'),
        ('15', 'Comparison with Other Messaging Platforms',         '20'),
        ('16', 'Quantum Threat Landscape',                          '21'),
        ('17', 'Sovereign Identity and Implications for Blockchain','22'),
        ('18', 'Technical Significance and Innovation',             '23'),
        ('19', 'Roadmap and Next Steps',                            '24'),
        ('20', 'Conclusion',                                        '25'),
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
        'platform built on the X1 blockchain. It combines four technology domains that '
        'have historically never appeared together in a single consumer product: '
        '<b>post-quantum cryptography</b>, <b>sovereign decentralised identity</b>, '
        '<b>zero-knowledge server architecture</b>, and <b>privacy-preserving payments</b>.',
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
    ]:
        story.append(B(item, S['bullet']))
    story += [SP(8),
        InfoBox('NOTE', 'xChat PQ is deployed on X1 testnet. The cryptographic protocol is production-grade.', doc_w, GREEN),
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
        SP(8),
    ]
    gap_data = [
        ['Feature',              'Signal', 'Telegram', 'WhatsApp', 'xChat PQ'],
        ['E2E encryption',       'YES',    'Opt-in',   'YES',      'YES'],
        ['Post-quantum crypto',  'NO',     'NO',       'NO',       'YES ML-KEM-768'],
        ['No phone/email reg.',  'NO',     'NO',       'NO',       'YES wallet only'],
        ['Wallet-unlinkable ID', 'NO',     'NO',       'NO',       'YES contactId'],
        ['No server key/history','NO',     'NO',       'NO',       'YES relay only'],
        ['Stealth payments',     'NO',     'NO',       'NO',       'YES 2-tx unlinked'],
        ['Encrypted IPFS archive','NO',    'NO',       'NO',       'YES permanent'],
        ['Per-message fwd secrecy','YES',  'Opt-in',   'YES',      'YES per-message'],
    ]
    story.append(make_tbl(gap_data,
        [doc_w*0.33, doc_w*0.13, doc_w*0.13, doc_w*0.13, doc_w*0.28],
        [('BACKGROUND',(4,1),(4,-1),PURPLE_DIM),
         ('TEXTCOLOR', (4,1),(4,-1),PURPLE_LIGHT),
         ('FONTNAME',  (4,1),(4,-1),'Helvetica-Bold'),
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
        'commitment. IPFS stores encrypted file bytes and conversation archives. Each layer '
        'independently upholds the privacy model.', S['body']), SP(8)]

    arch_data = [
        ['Layer', 'Component', 'Role', 'Knows Plaintext?'],
        ['Client (Browser)', 'xchat-pq-crypto.js\nxchat.js',
         'Derive keys, encrypt/decrypt\nall messages and files', 'YES only layer'],
        ['Relay (Server)', 'server.js WebSocket /ws',
         'Route ciphertext by contactId\nQueue offline messages', 'NO opaque blobs only'],
        ['Blockchain (X1)', 'xchat_pq_v2 program\nPDA per contactId',
         'Commit identity key_hash\nAnchor IPFS CIDs on-chain', 'NO hashes only'],
        ['IPFS (vault.x1.xyz)', 'Kubo RPC API pin=true',
         'Store encrypted message batches\nE2E file ciphertext', 'NO ciphertext only'],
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
            'contactIdB58 = base58(contactId)',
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
          'stealthId. Messages without a valid signature are dropped (fatal since 2026-03-11). '
          'The signature lives inside the AES-GCM ciphertext, invisible to the relay.', S['body']),
        code_block(
            'digest = SHA-256(content_bytes || timestamp_u64_be || recipientStealthId)\n'
            'sig    = Ed25519.sign(digest, signPrivKey)\n'
            '// Recipient drops message if sig missing or invalid', S),
        PageBreak()]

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
          'the stealthId without the ML-KEM public key.', S['body']),
        code_block(
            'walletSig --> HKDF --> mlKemSeed --> ML-KEM keygen --> mlKemPubKey\n'
            '                                                             |\n'
            '                                           stealthId = SHA-256(mlKemPubKey)\n'
            '                                                             |\n'
            '                      PDA = findProgramAddress(["xchat-id-v2", contactId],\n'
            '                                               BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw)', S),
        P('The contactId: Messaging Identity', S['h2']),
        P('The contactId goes one step further. It is derived from the Ed25519 signing key '
          'via HKDF with a distinct label. What users share with each other is only: '
          '{ contactId, mlKemPubKey, signPubKey }. The wallet address is never in this bundle.',
          S['body']),
        code_block(
            '// Two-hop derivation: wallet address is never in the path\n'
            'walletSig   --> HKDF(info="xchat-pq-v1-signing")    --> signPrivKey\n'
            'signPrivKey --> HKDF(info="xchat-contact-id-v1")    --> contactId\n\n'
            '// Public identity bundle shared with contacts:\n'
            '{ contactId: base58(contactId), mlKemPubKey: base64, signPubKey: base64 }\n'
            '// No wallet address. No stealthId. No on-chain link.', S),
        P('The relay\'s GET /api/identity/contact/:contactId endpoint returns keys without '
          'the wallet address. Even a compromised relay database reveals only contactId to '
          'keys, not wallet to keys.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S6 MESSAGE FLOW
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('6', 'Message Flow: Step by Step', S, doc_w))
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
        ('6', 'Delivery',
         'Server resolves contactId --> walletAddress --> WebSocket.\nServer never reads kemCt, matchTag, or blob.'),
    ]:
        story.append(step_tbl(num, title, desc))
        story.append(SP(2))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S7 IPFS ARCHIVE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('7', 'IPFS Message Archive: Permanent Encrypted History', S, doc_w))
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
        ['On clean logout',          'YES',        'YES',            'anchorAllPending(true): one wallet popup'],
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
    # S8 FILE TRANSFER
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('8', 'File Transfer: E2E Encrypted IPFS', S, doc_w))
    story += [SP(8), P(
        'In-chat files use the X25519 ECDH shared secret derived from participants\' Ed25519 '
        'signing keys. Both parties independently derive the same decryption key.', S['body']),
        code_block(
            'fileKey = HKDF-SHA256(ecdhSecret, info="x1-msg-v1-x1-file-v1", len=32)\n'
            'ct  = AES-256-GCM.encrypt(fileKey, iv, fileBytes)\n'
            'cid = POST vault.x1.xyz/ipfs/api/v0/add?pin=true\n\n'
            '// Attachment in encrypted chat message:\n'
            '{ type:"xchat-file-v1", cid, name, mime, size, iv: base64(iv) }', S),
        P('Privacy Proxy for Link Previews', S['h2']),
        P('URLs in messages are fetched server-side via /api/og, preventing client IP leakage '
          'to third-party websites. OG images are proxied via /api/proxy. YouTube uses the '
          'oEmbed API (clean JSON) rather than HTML scraping. The proxy strips all tracking '
          'parameters (UTM, fbclid, gclid) before fetching.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S9 STEALTH PAYMENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('9', 'Stealth Payments: Two-Transaction Unlinkability', S, doc_w))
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
            '// Tx1: Sender --> stealthPubKey (recipient never in Tx1)\n'
            '// conf.stealthEphPub = base64(ephX25519Pub) in encrypted message', S),
        P('Recipient Claim (No Wallet Popup)', S['h2']),
        code_block(
            'ephX25519Pub = b64decode(conf.stealthEphPub)  // 32 bytes\n'
            'ownX25519    = edwardsToMontgomeryPriv(signPrivKey)\n'
            'ecdhSecret   = X25519.getSharedSecret(ownX25519, ephX25519Pub)\n'
            'stealthSeed  = HKDF-SHA256(ecdhSecret, salt=ephX25519Pub, info="xchat-stealth-v1")\n'
            'stealthKey   = Keypair.fromSeed(stealthSeed)  // function scope only\n\n'
            '// Tx2: StealthAddress --> recipientRealWallet, signed by stealthKey\n'
            '// amount = balance - actualFee: stealth account closed at exactly 0', S),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S10 PAYMENT RECEIPTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('10', 'Per-Payment Encrypted Receipts', S, doc_w))
    story += [SP(8), P(
        'Each payment generates a cryptographic receipt with selective disclosure. '
        'The receipt key is deterministic and re-derivable at any time from the wallet signature.', S['body']),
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
          'the wallet address never crosses the party boundary in a payment confirmation.', S['body']),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S11 VOICE AND VIDEO
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('11', 'Voice and Video Calls: WebRTC DTLS-SRTP', S, doc_w))
    story += [SP(8), P(
        'Real-time voice and video calls use WebRTC. The media path is peer-to-peer: '
        'the relay is involved only in SDP/ICE signaling, never in the media stream.', S['body'])]
    for item in [
        '<b>DTLS for key exchange:</b> Peers negotiate a session key directly. No server involvement in media.',
        '<b>SRTP for media:</b> All audio/video encrypted by WebRTC natively.',
        '<b>STUN/ICE:</b> ~85% of connections succeed without TURN. Symmetric NAT (~15%) fails in v1.',
        '<b>Signaling privacy:</b> SDP/ICE forwarded by relay (plaintext) but contains no message content.',
        '<b>Call controls:</b> Mute, video toggle, mute speaker, 60-second unanswered timeout.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S12 SERVER ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('12', 'Server Architecture: The Thin Relay', S, doc_w))
    story += [SP(8), P(
        'server.js is intentionally minimal: a single Node.js file using Express and ws. '
        'Its only job is to route opaque byte sequences. It holds no message history, '
        'no private keys, and no plaintext of any kind.', S['body'])]
    store_data = [
        ['Data Type',             'Stored?', 'Duration',        'Notes'],
        ['Public identity keys',  'YES',     'Persistent',      'contactId to keys. No wallet in lookup response.'],
        ['Active WebSockets',     'In-memory','Until disconnect','Wallet addr to WS handle. Cleared on disconnect.'],
        ['Encrypted message blobs','NO',     'N/A',             'Forwarded or queued immediately, never persisted.'],
        ['Offline queue',         'In-memory','7 days, 200 max','pq_message only. Other types dropped offline.'],
        ['Message history',       'NO',      'N/A',             'No database. Relay restart clears transient state.'],
        ['Private keys',          'NO',      'N/A',             'Never sent to server by design.'],
    ]
    story.append(make_tbl(store_data, [doc_w*0.22, doc_w*0.10, doc_w*0.16, doc_w*0.52],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),
         ('TEXTCOLOR',(1,1),(1,1),AMBER),('TEXTCOLOR',(1,2),(1,2),AMBER),
         ('TEXTCOLOR',(1,3),(1,3),AMBER),('TEXTCOLOR',(1,4),(1,-1),RED)]))
    story += [SP(8), P('Security Hardening', S['h2'])]
    for item in [
        '<b>CORS:</b> Restricted to explicit origin allowlist: no wildcard.',
        '<b>CSP:</b> Content-Security-Policy with default-src none and explicit allowlists.',
        '<b>SSRF:</b> isPrivateUrl() covers RFC-1918, 169.254.x.x (cloud metadata), IPv4-mapped IPv6, hex/decimal loopback.',
        '<b>IP:</b> Rate limiting uses req.socket.remoteAddress only: X-Forwarded-For never trusted.',
        '<b>Relay frame injection:</b> conversation_cleared and message_deleted frames dropped client-side.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S13 PRIVACY MODEL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('13', 'Privacy Model: What Leaks and What Does Not', S, doc_w))
    story.append(SP(8))
    priv_data = [
        ['Observer',          'Can See',                                      'Cannot See'],
        ['Relay Server',
         'Wallet address (WS auth)\ncontactId (routing)\nTimestamp, online status',
         'Message content\nFile content\nPayment details\nIdentity beyond contactId'],
        ['X1 Blockchain',
         'Wallet paid fee\nstealthId (hash)\nkey_hash (hash)\nIPFS CID anchor',
         'Wallet to stealthId link\nAny message or file\nPayment parties (stealth)'],
        ['IPFS (vault.x1.xyz)',
         'Ciphertext (random bytes)\nCID (content hash)',
         'File or archive content\nDecryption key\nUploader identity'],
        ['Payment Observer\n(blockchain)',
         'StealthAddress (Tx1 recipient)\nStealth to Recipient wallet (Tx2)',
         'Sender real identity\nRecipient in Tx1\nPayment memo (in E2E msg)'],
    ]
    story.append(make_tbl(priv_data, [doc_w*0.18, doc_w*0.40, doc_w*0.42],
        [('TEXTCOLOR',(0,1),(0,-1),PURPLE_LIGHT),('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),
         ('TEXTCOLOR',(1,1),(1,-1),AMBER),('TEXTCOLOR',(2,1),(2,-1),GREEN),
         ('FONTSIZE', (0,1),(-1,-1),7.5),('VALIGN',(0,0),(-1,-1),'TOP'),
         ('TOPPADDING',(0,0),(-1,-1),5),('BOTTOMPADDING',(0,0),(-1,-1),5)]))
    story += [SP(8),
        InfoBox('REMAINING LEAK',
            'Relay WebSocket connections use wallet address for auth: relay sees wallet connection pairs.', doc_w, AMBER),
        SP(4),
        InfoBox('PLANNED FIX',
            'Migrate WS auth to stealthId/contactId: eliminates wallet address from relay entirely.', doc_w, GREEN),
        PageBreak()]

    # ════════════════════════════════════════════════════════════════════════
    # S14 CHALLENGES
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('14', 'Challenges in Building a Sovereign Privacy Stack', S, doc_w))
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
    ]

    for title, desc in challenges:
        story.append(KeepTogether([
            P(title, S['h2']),
            P(desc, S['body']),
            SP(6),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S15 COMPARISON
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('15', 'Comparison with Other Messaging Platforms', S, doc_w))
    story += [SP(8),
        P('vs. Signal', S['h2']),
        P('Signal is the gold standard for consumer E2E messaging. However: requires a phone number; '
          'uses ECDH (not fully post-quantum, partial PQXDH announced); relies on centralised servers; '
          'has no blockchain identity and no payments. Its per-session Double Ratchet is powerful '
          'but the KEM step is still breakable by a sufficiently large quantum computer.', S['body']),
        P('vs. Telegram', S['h2']),
        P('Telegram\'s default conversations are server-encrypted (Telegram holds keys). Secret Chats '
          'are E2E but require a phone number, are not per-message forward-secret, and store metadata '
          'on Telegram servers. No PQC, no blockchain identity, no payments.', S['body']),
        P('vs. Matrix / Element', S['h2']),
        P('Matrix is the closest philosophical cousin: federated, open, E2E via Megolm ratchet. '
          'But federation leaks metadata across homeservers, accounts require server registration, '
          'and there is no PQC, no blockchain identity, no payments.', S['body']),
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
    # S16 QUANTUM THREAT
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('16', 'Quantum Threat Landscape', S, doc_w))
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
        'AES-256-GCM: Grover halves effective key length to 128 bits, still computationally infeasible.',
        'Ed25519 is inside AES-GCM ciphertext: an attacker must break AES-GCM first.',
        'Full migration to ML-DSA (FIPS 204) message signing is planned for v2.0.',
        'Module-LWE (basis of ML-KEM) has been studied since 2005 with no known quantum speedup.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S17 SOVEREIGN IDENTITY AND BLOCKCHAIN IMPLICATIONS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('17', 'Sovereign Identity and Implications for Blockchain', S, doc_w))
    story += [SP(8), P(
        'xChat\'s identity model represents a new pattern for blockchain-based identity that '
        'has implications well beyond messaging. The core insight: a wallet address is a payment '
        'credential, not an identity. Conflating the two creates permanent, irreversible privacy '
        'loss. Separating them creates a new design space.', S['body']),
        P('What Sovereign Identity Means', S['h2']),
    ]
    for item in [
        '<b>Self-sovereign:</b> Your identity is derived from your own key material, not assigned by a registrar.',
        '<b>Unlinkable:</b> Your communication identity (contactId) cannot be linked to your payment identity (wallet) without your private key.',
        '<b>Deterministic:</b> Your identity is reproducible from a single wallet signature. No backup phrase, no key export, no account recovery service.',
        '<b>Composable:</b> The same key material produces different identities for different contexts. Each is independent and non-correlatable.',
        '<b>Verifiable:</b> Anyone can verify your identity is anchored on-chain without learning your wallet address.',
    ]:
        story.append(B(item, S['bullet']))
    story += [
        P('Implications for X1 and the Broader Blockchain Ecosystem', S['h2']),
        P('xChat\'s identity model is a template for how any dApp should handle user identity. '
          'The current state of Web3 -- where every app asks to "connect wallet" and immediately '
          'links your wallet address to your action -- is a privacy catastrophe. Every interaction '
          'is permanently, immutably on-chain: your DeFi history, your DAO votes, your messages, '
          'all linked to a single unchangeable address.', S['body']),
        SP(4),
        P('The patterns xChat demonstrates -- HKDF-derived sub-identities, stealth addresses, '
          'hash-only on-chain footprints -- are applicable to any Web3 application that values '
          'user privacy. For X1 specifically, xChat provides a reference implementation of '
          'privacy-preserving dApp design on Solana-compatible infrastructure.', S['body']),
        P('The Principle of Key Separation', S['h2']),
        P('The most important lesson from building xChat: use one key to pay, a different key '
          'to communicate, a different key to anchor identity. The wallet signature is the root '
          'of trust, but it never appears directly in any downstream system. This mirrors how '
          'TLS PKI works: the root CA never signs end-entity certificates directly.', S['body']),
        SP(4),
        P('Applied to blockchain: the era of "your wallet address is your username" must end '
          'if Web3 is to earn the trust of people who value privacy. xChat shows it is possible '
          'to have full blockchain functionality -- verifiable identity, on-chain commitments, '
          'native payments -- without sacrificing privacy. The cryptographic tools exist in '
          'every modern browser. The barrier is design, not technology.', S['body']),
        PageBreak(),
    ]

    # ════════════════════════════════════════════════════════════════════════
    # S18 TECHNICAL SIGNIFICANCE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('18', 'Technical Significance and Innovation', S, doc_w))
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
         'Recover your wallet phrase, recover all xChat keys and history.'),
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
    ]
    for title, desc in innovations:
        story.append(KeepTogether([
            P(title, S['h3']),
            P(desc, S['body']),
            SP(4),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S19 ROADMAP
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('19', 'Roadmap and Next Steps', S, doc_w))
    story.append(SP(8))

    roadmap = [
        ('v1.0 -- Current (Testnet)', '#22c55e', [
            'ML-KEM-768 + Ed25519 + AES-256-GCM end-to-end encryption',
            'contactId: wallet-unlinkable messaging identity',
            'On-chain identity anchor (PDA) via xchat_pq_v2 (BBNojDoee...)',
            'Stealth address payments (X25519 ECDH, two-tx unlinkability)',
            'Per-payment selective disclosure receipts (3 modes)',
            'IPFS encrypted message archive (linked-list, on-chain CID anchor)',
            'WebRTC voice and video calls',
            'E2E IPFS file transfer and personal encrypted vault',
            'Link previews via server-side privacy proxy (no IP leak)',
            'Message reactions, starred messages (click to navigate), pinning, reply-quoting',
            'Full security audit (2026-03-11): all 3 CRITICAL, 5 HIGH, 4 MEDIUM findings resolved',
        ]),
        ('v1.5 -- Near Term', '#f59e0b', [
            'Migrate WebSocket connections to stealthId/contactId (eliminates last relay metadata leak)',
            'TURN server integration (fix ~15% of calls failing behind symmetric NAT)',
            'Group chat with threshold ML-KEM key distribution',
            'Mobile PWA (Progressive Web App) support',
            'X1 mainnet launch',
            'Remove unsafe-inline from CSP (requires JS bundling or nonce-based CSP)',
        ]),
        ('v2.0 -- Medium Term', '#a78bfa', [
            'ML-DSA (FIPS 204) message signing: full post-quantum authentication stack',
            'Decentralised relay network: multiple operators, no single point of failure',
            'Multi-device support with device key attestation',
            'Message search (client-side, encrypted index)',
            'contactId rotation: re-derive with new label, notify contacts',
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
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # S20 CONCLUSION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('20', 'Conclusion', S, doc_w))
    story += [SP(8), P(
        'xChat PQ is the only messaging system that simultaneously achieves post-quantum '
        'forward secrecy, blockchain-anchored wallet-unlinkable identity, a zero-knowledge '
        'relay server, stealth payment routing, permanent encrypted IPFS message archives, '
        'and a privacy-preserving link preview proxy -- all in a browser-native application '
        'that requires no registration beyond connecting a wallet.', S['body']), SP(6), P(
        'Three security audits spanning March 2026 found and resolved 11 findings across '
        'the full codebase, leaving the system with no known open vulnerabilities. The '
        'cryptographic core (ML-KEM-768, AES-256-GCM, stealth ECDH, IPFS archive encryption) '
        'passed all audits without findings.', S['body']), SP(6), P(
        'The sovereign identity model xChat demonstrates is a template for how any blockchain '
        'application should handle user identity. The era of "wallet address as username" is a '
        'privacy catastrophe that Web3 cannot afford. xChat shows the alternative is buildable, '
        'auditable, and deployable today in a browser tab.', S['body']), SP(6), P(
        'The window to migrate to post-quantum cryptography before "harvest now, decrypt later" '
        'attacks become retroactively effective is open now. xChat PQ is designed to be that '
        'migration -- available today, requiring nothing but a wallet.', S['body']),
        SP(12), HR(color=PURPLE, thickness=2), SP(8),
    ]

    final_data = [
        ['Live Application',    'https://193.34.212.186:9443\nX1 Testnet  Browser-native  No registration'],
        ['Cryptographic Stack', 'ML-KEM-768 (FIPS 203)  Ed25519 (RFC 8032)  AES-256-GCM  HKDF-SHA256  X25519'],
        ['Active Program',      'BBNojDoeeeMxzsRXQWzKBu6wR47Gw6BzwXnURBNpGduw\nX1 Testnet  Anchor Framework'],
        ['Libraries',           '@noble/post-quantum  @noble/curves  @noble/hashes\n@noble/ciphers  @solana/web3.js'],
        ['Security Audits',     '2026-03-07  2026-03-08  2026-03-11  All findings resolved'],
    ]
    final_tbl = Table(final_data, colWidths=[doc_w*0.22, doc_w*0.78])
    final_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (0, -1), PURPLE_DIM),
        ('BACKGROUND',    (1, 0), (1, -1), BG_MID),
        ('TEXTCOLOR',     (0, 0), (0, -1), PURPLE_LIGHT),
        ('TEXTCOLOR',     (1, 0), (1, -1), TBL_LIGHT),
        ('FONTNAME',      (0, 0), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME',      (1, 0), (1, -1), 'Courier'),
        ('FONTSIZE',      (0, 0), (-1, -1), 8.5),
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
        title='xChat PQ  Technical White Paper v2.0',
        author='xChat PQ Project',
        subject='Post-Quantum Encrypted Chat on X1 Blockchain: Sovereign Identity, Stealth Payments, IPFS Archive',
        creator='ReportLab / xChat PQ',
    )

    story = build_story(styles, DOC_W)
    doc.build(story, onFirstPage=make_cover_footer, onLaterPages=make_header_footer)
    print('PDF written to: ' + OUTPUT)


if __name__ == '__main__':
    main()
