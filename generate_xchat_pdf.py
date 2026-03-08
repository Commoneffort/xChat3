#!/usr/bin/env python3
"""
xChat PQ — Technical White Paper PDF Generator
Uses ReportLab to produce a polished, multi-section PDF.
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
GREY_LIGHT   = HexColor('#1f2937')   # dark — body text on white page
GREY_MID     = HexColor('#374151')   # darker grey — captions, secondary text
GREY_DARK    = HexColor('#9ca3af')   # medium — table grid lines
TBL_LIGHT    = HexColor('#e5e7eb')   # light — text inside dark table cells
TBL_MID      = HexColor('#9ca3af')   # medium — muted text inside dark table cells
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
        # ── Cover ──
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

        # ── Section headings ──
        'h1': S('h1', fontSize=22, leading=28, textColor=PURPLE,
                fontName='Helvetica-Bold', spaceBefore=20, spaceAfter=8),
        'h2': S('h2', fontSize=15, leading=20, textColor=PURPLE_LIGHT,
                fontName='Helvetica-Bold', spaceBefore=14, spaceAfter=6),
        'h3': S('h3', fontSize=12, leading=17, textColor=HexColor('#111827'),
                fontName='Helvetica-Bold', spaceBefore=10, spaceAfter=4),

        # ── Body ──
        'body': S('body', fontSize=10, leading=15, textColor=GREY_LIGHT,
                  fontName='Helvetica', alignment=TA_JUSTIFY,
                  spaceBefore=4, spaceAfter=4),
        'bullet': S('bullet', fontSize=10, leading=15, textColor=GREY_LIGHT,
                    fontName='Helvetica', leftIndent=14, spaceBefore=2,
                    spaceAfter=2, bulletIndent=4),
        'caption': S('caption', fontSize=8, leading=11, textColor=GREY_MID,
                     fontName='Helvetica', alignment=TA_CENTER, spaceAfter=6),

        # ── Code ──
        'code': S('code', fontSize=8, leading=12, textColor=CODE_FG,
                  fontName='Courier', backColor=CODE_BG,
                  leftIndent=10, rightIndent=10, spaceBefore=6,
                  spaceAfter=6, borderPadding=(6, 8, 6, 8)),

        # ── Callout ──
        'callout': S('callout', fontSize=10, leading=15, textColor=WHITE,
                     fontName='Helvetica-Bold', alignment=TA_CENTER),
    }


# ── Custom Flowables ──────────────────────────────────────────────────────────

class ColorRect(Flowable):
    """A solid-colour rectangle (used for section headers and dividers)."""
    def __init__(self, w, h, color, radius=4):
        Flowable.__init__(self)
        self.w = w
        self.h = h
        self.color = color
        self.radius = radius

    def draw(self):
        self.canv.setFillColor(self.color)
        self.canv.roundRect(0, 0, self.w, self.h, self.radius, fill=1, stroke=0)


class SectionBanner(Flowable):
    """Purple banner with section number and title."""
    def __init__(self, number, title, width, styles):
        Flowable.__init__(self)
        self.number  = number
        self.title   = title
        self.width   = width
        self.styles  = styles
        self.height  = 36

    def wrap(self, availW, availH):
        return self.width, self.height

    def draw(self):
        c = self.canv
        c.setFillColor(PURPLE_DIM)
        c.roundRect(0, 0, self.width, self.height, 6, fill=1, stroke=0)
        c.setStrokeColor(PURPLE)
        c.setLineWidth(1.2)
        c.roundRect(0, 0, self.width, self.height, 6, fill=0, stroke=1)
        # Number pill
        pill_w = 28
        c.setFillColor(PURPLE)
        c.roundRect(10, 6, pill_w, 24, 4, fill=1, stroke=0)
        c.setFillColor(WHITE)
        c.setFont('Helvetica-Bold', 11)
        c.drawCentredString(10 + pill_w/2, 14, self.number)
        # Title
        c.setFillColor(WHITE)
        c.setFont('Helvetica-Bold', 14)
        c.drawString(48, 13, self.title)


class InfoBox(Flowable):
    """Coloured info / warning box with a label."""
    def __init__(self, label, text, width, color=GREEN, label_color=None):
        Flowable.__init__(self)
        self.label       = label
        self.text        = text
        self.width       = width
        self.box_color   = HexColor(int(color.hexval()[1:], 16) & 0x1a1a1a | 0x0d0d0d) if False else color
        self.label_color = label_color or color
        self.color       = color

    def wrap(self, availW, availH):
        return self.width, 36

    def draw(self):
        c = self.canv
        # Background stripe
        c.setFillColor(HexColor('#1a2a1a') if self.color == GREEN else
                       HexColor('#2a1a1a') if self.color == RED else
                       HexColor('#2a2a1a'))
        c.roundRect(0, 0, self.width, 36, 5, fill=1, stroke=0)
        c.setStrokeColor(self.color)
        c.setLineWidth(1)
        c.roundRect(0, 0, self.width, 36, 5, fill=0, stroke=1)
        # Left accent bar
        c.setFillColor(self.color)
        c.rect(0, 0, 4, 36, fill=1, stroke=0)
        c.setFillColor(self.color)
        c.setFont('Helvetica-Bold', 9)
        c.drawString(12, 22, self.label)
        c.setFillColor(GREY_LIGHT)
        c.setFont('Helvetica', 9)
        c.drawString(12, 10, self.text[:110])


class KeyValueTable(Flowable):
    """Simple two-column label/value table."""
    def __init__(self, rows, width):
        Flowable.__init__(self)
        self.rows  = rows
        self.width = width

    def wrap(self, a, b):
        return self.width, len(self.rows) * 20 + 8

    def draw(self):
        c   = self.canv
        col = self.width * 0.35
        y   = len(self.rows) * 20
        for i, (label, val) in enumerate(self.rows):
            bg = HexColor('#1a1a1f') if i % 2 == 0 else HexColor('#131318')
            c.setFillColor(bg)
            c.rect(0, y - 20, self.width, 20, fill=1, stroke=0)
            c.setFillColor(PURPLE_LIGHT)
            c.setFont('Helvetica-Bold', 8)
            c.drawString(8, y - 14, label)
            c.setFillColor(GREY_LIGHT)
            c.setFont('Courier', 8)
            c.drawString(col + 8, y - 14, str(val))
            y -= 20


# ── Helper ────────────────────────────────────────────────────────────────────

def P(text, style):
    return Paragraph(text, style)

def B(text, style):
    """Bullet paragraph with a unicode bullet prefix."""
    return Paragraph(f'<bullet>•</bullet> {text}', style)

def HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6):
    return HRFlowable(width='100%', thickness=thickness, color=color,
                      spaceBefore=spaceB, spaceAfter=spaceA)

def SP(n=6):
    return Spacer(1, n)

def banner(num, title, styles, doc_w):
    return SectionBanner(num, title, doc_w, styles)

def code_block(text, styles):
    lines = text.strip()
    return P(f'<font face="Courier" size="8"><pre>{lines}</pre></font>', styles['code'])


# ── Page templates ────────────────────────────────────────────────────────────

def make_header_footer(canvas, doc):
    canvas.saveState()
    # Header bar
    canvas.setFillColor(BG_MID)
    canvas.rect(0, PAGE_H - 1.4*cm, PAGE_W, 1.4*cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(0, PAGE_H - 1.4*cm, PAGE_W, 2, fill=1, stroke=0)
    canvas.setFillColor(GREY_MID)
    canvas.setFont('Helvetica', 8)
    canvas.drawString(MARGIN, PAGE_H - 1.0*cm, 'xChat PQ — Post-Quantum Encrypted Chat on X1 Blockchain')
    canvas.setFillColor(PURPLE_LIGHT)
    canvas.drawRightString(PAGE_W - MARGIN, PAGE_H - 1.0*cm, 'TECHNICAL WHITE PAPER')
    # Footer
    canvas.setFillColor(BG_MID)
    canvas.rect(0, 0, PAGE_W, 1.2*cm, fill=1, stroke=0)
    canvas.setFillColor(PURPLE)
    canvas.rect(0, 1.2*cm, PAGE_W, 1.5, fill=1, stroke=0)
    canvas.setFillColor(GREY_MID)
    canvas.setFont('Helvetica', 8)
    canvas.drawString(MARGIN, 0.45*cm, '© 2026 xChat PQ Project · X1 Blockchain · All cryptographic primitives are NIST-standardised or IETF-specified')
    canvas.setFillColor(PURPLE_LIGHT)
    canvas.drawRightString(PAGE_W - MARGIN, 0.45*cm, f'Page {doc.page}')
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
    # COVER PAGE
    # ════════════════════════════════════════════════════════════════════════

    # Dark cover background via a large rect
    story.append(ColorRect(doc_w, 6*cm, BG_DARK))
    story.append(SP(20))
    story.append(P('xChat PQ', S['cover_title']))
    story.append(P('Post-Quantum Encrypted Chat on X1 Blockchain', S['cover_sub']))
    story.append(SP(8))
    story.append(HR(color=PURPLE, thickness=2, spaceB=10, spaceA=10))
    story.append(P(
        'ML-KEM-768 · Ed25519 · AES-256-GCM · HKDF-SHA256 · WebRTC DTLS-SRTP · IPFS E2E',
        S['cover_tagline']))
    story.append(SP(30))
    story.append(P('TECHNICAL WHITE PAPER', S['cover_meta']))
    story.append(P(f'Version 1.0 · {datetime.date.today().strftime("%B %Y")}', S['cover_meta']))
    story.append(SP(10))
    story.append(HR(color=GREY_DARK, thickness=0.5, spaceB=6, spaceA=6))

    # Quick-glance spec table on cover
    cover_data = [
        ['Component', 'Technology', 'Standard'],
        ['Key Exchange',     'ML-KEM-768 (Kyber)',   'NIST FIPS 203'],
        ['Signing',          'Ed25519',               'RFC 8032'],
        ['Symmetric Enc.',   'AES-256-GCM',           'NIST SP 800-38D'],
        ['Key Derivation',   'HKDF-SHA256',           'RFC 5869'],
        ['File Transfer',    'X25519 ECDH + IPFS',    'RFC 7748'],
        ['Voice/Video',      'WebRTC DTLS-SRTP',      'RFC 5764'],
        ['Blockchain',       'Solana / X1 Testnet',   'Anchor Framework'],
    ]
    cover_tbl = Table(cover_data, colWidths=[doc_w*0.28, doc_w*0.38, doc_w*0.34])
    cover_tbl.setStyle(TableStyle([
        ('BACKGROUND',   (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',    (0, 0), (-1, 0), WHITE),
        ('FONTNAME',     (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',     (0, 0), (-1, 0), 9),
        ('BACKGROUND',   (0, 1), (-1, -1), BG_MID),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',    (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',    (0, 1), (0, -1), PURPLE_LIGHT),
        ('FONTNAME',     (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME',     (1, 1), (-1, -1), 'Courier'),
        ('FONTSIZE',     (0, 1), (-1, -1), 8),
        ('GRID',         (0, 0), (-1, -1), 0.5, GREY_DARK),
        ('TOPPADDING',   (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING',(0, 0), (-1, -1), 5),
        ('LEFTPADDING',  (0, 0), (-1, -1), 8),
        ('RIGHTPADDING', (0, 0), (-1, -1), 8),
        ('ROUNDEDCORNERS', [4]),
    ]))
    story.append(cover_tbl)
    story.append(SP(16))
    story.append(P(
        'Live at <font color="#a78bfa">https://193.34.212.186:9443</font> · '
        'X1 Testnet · Open Source',
        S['cover_meta']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # TABLE OF CONTENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(P('Table of Contents', S['h1']))
    story.append(HR(color=PURPLE, thickness=1.5, spaceB=8, spaceA=8))

    toc = [
        ('1', 'Introduction & Mission',                        '3'),
        ('2', 'The Problem with Current Messaging Platforms',  '4'),
        ('3', 'Architecture Overview',                         '5'),
        ('4', 'Cryptographic Protocol in Depth',               '6'),
        ('5', 'On-Chain Identity — Zero Wallet Linkage',       '8'),
        ('6', 'Message Flow — Step by Step',                   '9'),
        ('7', 'File Transfer: E2E Encrypted IPFS',             '10'),
        ('8', 'Payments: Native Crypto Transfers in Chat',     '11'),
        ('9', 'Voice & Video Calls — WebRTC DTLS-SRTP',        '12'),
        ('10','Server Architecture — The Thin Relay',          '13'),
        ('11','Comparison with Other Messaging Platforms',     '14'),
        ('12','Privacy Model — What Leaks and What Doesn\'t',  '16'),
        ('13','Quantum Threat Landscape & Why It Matters Now', '17'),
        ('14','Technical Significance & Innovation',           '18'),
        ('15','Roadmap & Future Development',                  '19'),
        ('16','Conclusion',                                    '20'),
    ]
    for num, title, pg in toc:
        dots = '·' * max(1, 72 - len(num) - len(title) - len(pg))
        story.append(P(
            f'<font color="#7c3aed"><b>{num}.</b></font> '
            f'<font color="#e5e7eb">{title}</font> '
            f'<font color="#4b5563">{dots}</font> '
            f'<font color="#a78bfa">{pg}</font>',
            S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §1 INTRODUCTION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('1', 'Introduction & Mission', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat PQ is a post-quantum encrypted, blockchain-anchored instant messaging '
        'platform built on the X1 blockchain. It combines three cutting-edge technology '
        'domains that have historically never appeared together in a single consumer product: '
        '<b>post-quantum cryptography</b>, <b>decentralised identity</b>, and '
        '<b>zero-knowledge server architecture</b>.',
        S['body']))
    story.append(SP(6))
    story.append(P(
        'The project was built in response to a convergence of threats that existing messaging '
        'platforms have failed to address. Centralised servers accumulate message histories, '
        'identity graphs, and encryption keys — a single breach exposes everything. Meanwhile, '
        'quantum computers are advancing toward the capability to break the elliptic-curve '
        'and RSA cryptography that underpins virtually every secure messaging system in use '
        'today, including Signal, WhatsApp, Telegram, and iMessage.',
        S['body']))
    story.append(SP(6))
    story.append(P('<b>Core Mission:</b>', S['h3']))
    for item in [
        'Deliver provably private, forward-secret messaging that survives both classical and quantum adversaries.',
        'Eliminate the server as a point of trust — the relay stores nothing, knows nothing.',
        'Anchor identity on-chain without linking it to a wallet address or any real-world identity.',
        'Make advanced cryptography transparent: users should not need to understand KEM or HKDF to benefit from it.',
        'Integrate payments natively — every conversation is also a payment channel.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(SP(8))
    story.append(InfoBox('NOTE', 'xChat PQ is deployed on X1 testnet. The cryptographic protocol is production-grade.', doc_w, GREEN))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §2 PROBLEM STATEMENT
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('2', 'The Problem with Current Messaging Platforms', S, doc_w))
    story.append(SP(8))

    story.append(P('2.1  Centralised Trust is a Single Point of Failure', S['h2']))
    story.append(P(
        'Signal, Telegram, WhatsApp, and iMessage all rely on centralised infrastructure. '
        'Even when end-to-end encryption is used, the servers retain metadata: who talked to '
        'whom, when, how frequently, and for how long. This traffic analysis is often more '
        'revealing than the message content itself. A court order, a rogue employee, or a '
        'data breach can expose the full social graph of every user.',
        S['body']))

    story.append(P('2.2  Quantum Computers Will Break Today\'s Crypto', S['h2']))
    story.append(P(
        'The elliptic-curve Diffie-Hellman (ECDH) and RSA key exchanges that protect most '
        'messaging platforms today are vulnerable to Shor\'s algorithm, which runs efficiently '
        'on a sufficiently large quantum computer. NIST has been running the Post-Quantum '
        'Cryptography Standardisation process since 2016 precisely because this threat is '
        'considered credible within the 10–15 year horizon. "Harvest now, decrypt later" attacks '
        'are already happening: adversaries record encrypted traffic today to decrypt it once '
        'quantum hardware matures. Messages sent in 2024 could be decrypted in 2034.',
        S['body']))

    story.append(P('2.3  Identity is Tied to Phone Numbers or Email', S['h2']))
    story.append(P(
        'Every major messaging platform requires a phone number or email address. This '
        'immediately links digital identity to real-world identity, making true anonymity '
        'impossible. Web3 wallets provide a superior primitive: a cryptographic keypair '
        'that the user generates themselves, with no registration authority.',
        S['body']))

    story.append(P('2.4  Payments Require Leaving the App', S['h2']))
    story.append(P(
        'In crypto-native communities, every conversation eventually involves a payment. '
        'Existing platforms offer no way to send cryptocurrency inside a chat. Users must '
        'leave the conversation, open a separate wallet, copy-paste addresses, and hope '
        'the recipient is watching. This workflow is friction-heavy and error-prone.',
        S['body']))

    story.append(SP(8))
    # Comparison mini-table
    story.append(P('<b>Feature gap — mainstream vs. xChat PQ</b>', S['h3']))
    gap_data = [
        ['Feature',              'Signal', 'Telegram', 'WhatsApp', 'xChat PQ'],
        ['E2E encryption',       '✓',      'Opt-in',   '✓',        '✓'],
        ['Post-quantum crypto',  '✗',      '✗',        '✗',        '✓ ML-KEM-768'],
        ['No phone/email reg.',  '✗',      '✗',        '✗',        '✓ wallet only'],
        ['No server key/history','✗',      '✗',        '✗',        '✓ relay only'],
        ['On-chain identity',    '✗',      '✗',        '✗',        '✓ PDA'],
        ['Integrated payments',  '✗',      '✗',        '✗',        '✓ XNT/SOL'],
        ['E2E file transfer',    '✓',      '✗',        '✓',        '✓ IPFS E2E'],
        ['Forward secrecy',      '✓',      'Opt-in',   '✓',        '✓ per-message'],
        ['Open source',          '✓',      'Partial',  '✗',        '✓'],
    ]
    gap_tbl = Table(gap_data, colWidths=[doc_w*0.32, doc_w*0.14, doc_w*0.14, doc_w*0.14, doc_w*0.26])
    gap_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (1, 1), (3, -1), TBL_MID),
        ('FONTNAME',      (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTNAME',      (1, 1), (-1, -1), 'Helvetica'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('ALIGN',         (1, 0), (-1, -1), 'CENTER'),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
        # Highlight xChat column
        ('BACKGROUND',    (4, 1), (4, -1), PURPLE_DIM),
        ('TEXTCOLOR',     (4, 1), (4, -1), PURPLE_LIGHT),
        ('FONTNAME',      (4, 1), (4, -1), 'Helvetica-Bold'),
    ]))
    story.append(gap_tbl)
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §3 ARCHITECTURE OVERVIEW
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('3', 'Architecture Overview', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat PQ follows a strict separation of concerns. The browser is the only place '
        'where plaintext and private keys ever exist. The relay server is a thin pipe that '
        'routes opaque ciphertext blobs. The blockchain provides tamper-evident identity '
        'commitment. IPFS stores encrypted file bytes. Each layer independently upholds '
        'the privacy model — no single layer can compromise it alone.',
        S['body']))
    story.append(SP(8))

    # Architecture diagram via table
    arch_data = [
        ['Layer', 'Component', 'Role', 'Knows Plaintext?'],
        ['Client\n(Browser)', 'xchat-pq-crypto.js\nxchat.js', 'Derive keys, encrypt/decrypt\nall messages and files', 'YES — only layer'],
        ['Relay\n(Server)', 'server.js\nWebSocket /ws', 'Route ciphertext by wallet addr\nStore nothing permanently', 'NO — opaque blobs only'],
        ['Blockchain\n(X1 / Solana)', 'Anchor program\nPDA per stealthId', 'Commit identity key_hash\nVerify anchoring', 'NO — hash only'],
        ['IPFS\n(vault.x1.xyz)', 'Kubo RPC API\npin=true', 'Store encrypted file bytes\nContent-addressed retrieval', 'NO — ciphertext only'],
        ['WebRTC\n(P2P)', 'DTLS-SRTP\nSTUN negotiation', 'Direct peer media stream\nNo server in media path', 'Peers only — E2E'],
    ]
    arch_tbl = Table(arch_data, colWidths=[doc_w*0.15, doc_w*0.22, doc_w*0.37, doc_w*0.26])
    arch_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (0, 1), (0, -1), PURPLE_LIGHT),
        ('TEXTCOLOR',     (-1, 1), (-1, 1), GREEN),
        ('TEXTCOLOR',     (-1, 2), (-1, -1), RED),
        ('FONTNAME',      (0, 1), (-1, -1), 'Helvetica'),
        ('FONTNAME',      (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('VALIGN',        (0, 0), (-1, -1), 'MIDDLE'),
        ('TOPPADDING',    (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]))
    story.append(arch_tbl)

    story.append(SP(10))
    story.append(P('Key Design Principles', S['h2']))
    for item in [
        '<b>Server-Zero:</b> The relay routes messages without ever reading them. No message history is persisted — a relay restart clears all state.',
        '<b>Client-Sovereign Keys:</b> All private keys are derived in the browser from a single wallet signature. The server never receives a key of any kind.',
        '<b>Per-Message Forward Secrecy:</b> Every message uses a fresh ML-KEM encapsulation. Compromising any message\'s ciphertext reveals nothing about past or future messages.',
        '<b>Stealth Identity:</b> The on-chain identity anchor is a SHA-256 hash of the ML-KEM public key — unlinkable to the wallet address without the key material.',
        '<b>Defence in Depth:</b> Encryption (AES-GCM), authentication (Ed25519), and routing confidentiality (stealth IDs) are independent layers. Breaking one does not break others.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §4 CRYPTOGRAPHIC PROTOCOL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('4', 'Cryptographic Protocol in Depth', S, doc_w))
    story.append(SP(8))

    story.append(P('4.1  Identity Derivation', S['h2']))
    story.append(P(
        'When a user connects their Solana-compatible wallet, xChat requests a single '
        'deterministic signature of the string <font face="Courier" size="9">'
        '"xChat PQ v1 — identity"</font>. This 64-byte Ed25519 signature becomes the '
        'root entropy for all subsequent key derivation. The wallet is never touched again '
        'for messaging — only for on-chain fee payment.',
        S['body']))

    story.append(code_block(
        '// ML-KEM-768 keypair — 64 bytes of entropy from wallet sig\n'
        'mlKemSeed    = HKDF-SHA256(walletSig, info="xchat-pq-v1-mlkem768", len=64)\n'
        '{mlKemPub, mlKemSec} = ML_KEM_768.keygen(mlKemSeed)\n\n'
        '// Ed25519 signing keypair — 32 bytes\n'
        'signSeed     = HKDF-SHA256(walletSig, info="xchat-pq-v1-signing", len=32)\n'
        'signPrivKey  = signSeed\n'
        'signPubKey   = Ed25519.getPublicKey(signSeed)\n\n'
        '// Stealth ID — the only on-chain footprint\n'
        'stealthId    = SHA-256(mlKemPubKey)    // 32 bytes\n'
        'stealthIdB58 = base58(stealthId)       // Solana-compatible encoding',
        S))

    story.append(P(
        'The derived keys live in <font face="Courier" size="9">sessionStorage</font> — '
        'they are wiped when the browser tab closes. Contacts are stored in '
        '<font face="Courier" size="9">localStorage</font> with public keys base64-encoded '
        '(raw Uint8Array cannot survive JSON serialisation).',
        S['body']))

    story.append(P('4.2  ML-KEM-768 Key Encapsulation', S['h2']))
    story.append(P(
        'ML-KEM-768 (Module Lattice-based Key Encapsulation Mechanism, security level 3) '
        'is the NIST FIPS 203 standard for post-quantum key exchange. It replaces '
        'Diffie-Hellman and ECDH for the key establishment step. Key properties:',
        S['body']))

    kem_data = [
        ['Parameter',        'ML-KEM-768 Value',   'ECDH-P256 Equivalent'],
        ['Public key size',  '1 184 bytes',         '64 bytes'],
        ['Secret key size',  '2 400 bytes',         '32 bytes'],
        ['Ciphertext size',  '1 088 bytes',         '64 bytes'],
        ['Shared secret',    '32 bytes',            '32 bytes'],
        ['Security level',   'NIST Level 3 (≥AES-192)', 'NIST Level 1 (~AES-128)'],
        ['Quantum-safe',     'YES (lattice-hard)',   'NO (Shor\'s algorithm)'],
        ['Forward secrecy',  'Per-message (fresh encap)', 'Session-level (DH)'],
    ]
    kem_tbl = Table(kem_data, colWidths=[doc_w*0.30, doc_w*0.35, doc_w*0.35])
    kem_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (0, 1), (0, -1), PURPLE_LIGHT),
        ('FONTNAME',      (0, 1), (-1, -1), 'Courier'),
        ('FONTNAME',      (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
        ('BACKGROUND',    (1, 1), (1, -1), PURPLE_DIM),
        ('TEXTCOLOR',     (1, 1), (1, -1), PURPLE_LIGHT),
    ]))
    story.append(kem_tbl)
    story.append(SP(8))

    story.append(P('4.3  AES-256-GCM Payload Encryption', S['h2']))
    story.append(P(
        'The 32-byte shared secret from ML-KEM is domain-separated into a message key '
        'via HKDF before use in AES-256-GCM. This ensures the same shared secret can '
        'safely produce distinct keys for messages and file attachments without reuse.',
        S['body']))
    story.append(code_block(
        '// Domain-separate the KEM output before using as AES key\n'
        'msgKey = HKDF-SHA256(sharedSecret, info="xchat-pq-v1-msg", len=32)\n\n'
        '// Encrypt with fresh 12-byte IV each time\n'
        'iv         = randomBytes(12)\n'
        'ciphertext = AES-256-GCM.encrypt(msgKey, iv, JSON.stringify(payload))\n'
        'blob       = iv || ciphertext      // sent to relay as opaque bytes',
        S))

    story.append(P('4.4  Ed25519 Message Authentication', S['h2']))
    story.append(P(
        'Each message payload carries an Ed25519 signature embedded inside the AES ciphertext. '
        'The signed data includes the content, a millisecond timestamp, and the recipient\'s '
        'stealth ID — preventing replay attacks and cross-user forgeries. The signature '
        'is invisible to the relay server.',
        S['body']))
    story.append(code_block(
        '// What gets signed (SHA-256 of the concatenation)\n'
        'digest = SHA-256(content_bytes || timestamp_u64_be || recipientStealthId)\n'
        'sig    = Ed25519.sign(digest, signPrivKey)\n\n'
        '// Verification by recipient after decryption\n'
        'Ed25519.verify(sig, digest, contact.signPubKey)  // throws if forged',
        S))

    story.append(P('4.5  Match Tag — Efficient Recipient Scanning', S['h2']))
    story.append(P(
        'Rather than the relay routing by plaintext address, each message carries an '
        '8-byte HMAC-SHA256 match tag derived from the shared secret. This gives a '
        '1-in-2⁶⁴ false positive rate — effectively zero — while allowing recipients '
        'to scan for messages intended for them without decrypting irrelevant ones.',
        S['body']))
    story.append(code_block(
        'matchTag = HMAC-SHA256(sharedSecret, "xchat-pq-v1-tag")[0:8]',
        S))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §5 ON-CHAIN IDENTITY
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('5', 'On-Chain Identity — Zero Wallet Linkage', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat\'s identity model solves a fundamental problem: how to publish a cryptographic '
        'identity that is verifiable and tamper-evident, without linking it to the wallet '
        'address that paid for it.',
        S['body']))

    story.append(P('The Stealth ID', S['h2']))
    story.append(P(
        'The stealth ID is SHA-256 of the ML-KEM public key, encoded as a base58 string. '
        'This is the only value stored on-chain. An observer who knows the stealth ID '
        'cannot derive the wallet address, and an observer who knows the wallet address '
        'cannot derive the stealth ID — unless they have the ML-KEM public key, which '
        'is only distributed peer-to-peer via the relay\'s public identity API.',
        S['body']))

    story.append(P('The Identity Anchor Program', S['h2']))
    story.append(P(
        'A Solana/X1 Anchor program stores a Program Derived Account (PDA) for each '
        'registered identity. The PDA seeds are deterministic from the stealth ID itself, '
        'so any party can verify the account address independently.',
        S['body']))
    story.append(code_block(
        '// PDA derivation — seeds: ["xchat-id", stealthId (32 bytes)]\n'
        'PDA = findProgramAddress(["xchat-id", stealthId], PROGRAM_ID)\n\n'
        '// Account data layout (81 bytes)\n'
        '[8 disc][32 stealthId][32 keyHash][8 anchoredAt_unix_ms][1 bump]\n\n'
        '// keyHash = SHA-256(ml_kem_pubkey || sign_pubkey)\n'
        '// This commits to BOTH keys in a single 32-byte hash',
        S))

    story.append(P('Why the Wallet Address is Not in the Seeds', S['h2']))
    story.append(P(
        'Standard Solana programs use the wallet address in PDA seeds, directly associating '
        'a program account with a wallet. xChat uses only the stealth ID — a hash of a '
        'key that itself is derived from the wallet signature, but not from the wallet address. '
        'The chain of derivation is:',
        S['body']))
    story.append(code_block(
        'walletSig → (HKDF) → mlKemSeed → (ML-KEM keygen) → mlKemPubKey\n'
        '                                                          ↓\n'
        '                                              stealthId = SHA-256(mlKemPubKey)\n'
        '                                                          ↓\n'
        '                                              PDA seeds = ["xchat-id", stealthId]',
        S))
    story.append(P(
        'An adversary who observes the on-chain transaction sees only that some wallet paid '
        'a transaction fee to create a PDA whose seeds involve a 32-byte hash. The hash '
        'is computationally irreversible. Without the ML-KEM public key, the wallet address '
        'is unknowable from the on-chain data.',
        S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §6 MESSAGE FLOW
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('6', 'Message Flow — Step by Step', S, doc_w))
    story.append(SP(8))

    story.append(P('Sending a Message', S['h2']))
    steps_send = [
        ('1', 'Key Exchange',   'Sender calls ML_KEM_768.encapsulate(recipientMlKemPubKey)\n→ produces (kemCt: 1088 bytes, sharedSecret: 32 bytes). Fresh per message.'),
        ('2', 'Match Tag',      'matchTag = HMAC-SHA256(sharedSecret, "xchat-pq-v1-tag")[0:8]\n→ 8-byte routing hint, useless without the shared secret.'),
        ('3', 'Sign Content',   'digest = SHA-256(content || timestamp_u64_be || recipientStealthId)\nsig = Ed25519.sign(digest, signPrivKey)'),
        ('4', 'Encrypt',        'msgKey = HKDF-SHA256(sharedSecret, "xchat-pq-v1-msg", 32)\niv = randomBytes(12)\nblob = iv || AES-256-GCM.encrypt(msgKey, iv, payload_json)'),
        ('5', 'Relay',          'POST /api/relay { to: recipientWallet, type: "pq_message",\n  kemCt: base64(kemCt), matchTag: hex(matchTag), blob: base64(blob) }'),
        ('6', 'Delivery',       'Server forwards entire body to recipient\'s WebSocket.\nServer never reads kemCt, matchTag, or blob content.'),
    ]
    for num, title, desc in steps_send:
        step_data = [[f'  {num}  ', f'<b>{title}</b>\n{desc}']]
        step_tbl = Table(step_data, colWidths=[0.8*cm, doc_w - 0.8*cm])
        step_tbl.setStyle(TableStyle([
            ('BACKGROUND',    (0, 0), (0, 0), PURPLE),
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
        story.append(step_tbl)
        story.append(SP(2))

    story.append(SP(6))
    story.append(P('Receiving a Message', S['h2']))
    steps_recv = [
        ('1', 'Identify',       'matchTag checked against HMAC-SHA256(tryDecap(kemCt), tag_info)[0:8]\nIf tags match → message is for us. 1-in-2⁶⁴ chance of false positive.'),
        ('2', 'Decapsulate',    'sharedSecret = ML_KEM_768.decapsulate(kemCt, mlKemSecretKey)\n→ same 32 bytes the sender derived.'),
        ('3', 'Decrypt',        'msgKey = HKDF-SHA256(sharedSecret, "xchat-pq-v1-msg", 32)\npayload = AES-256-GCM.decrypt(msgKey, blob[0:12], blob[12:])'),
        ('4', 'Verify',         'digest = SHA-256(content || timestamp_u64_be || myStealthId)\nEd25519.verify(payload.sig, digest, contact.signPubKey)'),
        ('5', 'Display',        'Message rendered in UI. Read receipt sent back via relay.\nSeenMessageIds deduplicated to prevent double-display.'),
    ]
    for num, title, desc in steps_recv:
        step_data = [[f'  {num}  ', f'<b>{title}</b>\n{desc}']]
        step_tbl = Table(step_data, colWidths=[0.8*cm, doc_w - 0.8*cm])
        step_tbl.setStyle(TableStyle([
            ('BACKGROUND',    (0, 0), (0, 0), GREEN),
            ('BACKGROUND',    (1, 0), (1, 0), HexColor('#1a1f1a')),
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
        story.append(step_tbl)
        story.append(SP(2))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §7 IPFS FILE TRANSFER
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('7', 'File Transfer: E2E Encrypted IPFS', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat integrates with the IPFS node at vault.x1.xyz to provide end-to-end '
        'encrypted file sharing. The design ensures the IPFS node stores only '
        'indistinguishable ciphertext — no key, no filename (beyond the encrypted blob), '
        'and no metadata that identifies the content or the parties.',
        S['body']))

    story.append(P('In-Chat File Transfer', S['h2']))
    story.append(P(
        'Files shared in a conversation use the X25519 ECDH shared secret derived from '
        'the participants\' Ed25519 signing keys (converted to Montgomery form via '
        'edwardsToMontgomery). This means both parties can independently derive the same '
        'decryption key without any additional key exchange round-trip.',
        S['body']))
    story.append(code_block(
        '// Key derivation — mirrors the message key but with a different label\n'
        'senderX25519Priv   = edwardsToMontgomeryPriv(signPrivKey)\n'
        'recipientX25519Pub = edwardsToMontgomeryPub(contact.signPubKey)\n'
        'sharedSecret       = X25519.getSharedSecret(senderX25519Priv, recipientX25519Pub)\n'
        'fileKey            = HKDF-SHA256(sharedSecret, "x1-msg-v1-x1-file-v1", 32)\n\n'
        '// Encryption\n'
        'iv         = randomBytes(12)\n'
        'ciphertext = AES-256-GCM.encrypt(fileKey, iv, fileBytes)\n\n'
        '// Upload to IPFS — server receives only ciphertext\n'
        'cid = POST vault.x1.xyz/ipfs/api/v0/add?pin=true { multipart: ciphertext }\n\n'
        '// Attachment payload embedded in encrypted chat message\n'
        '{ type:"xchat-file-v1", cid, name, mime, size, iv: base64(iv) }',
        S))

    story.append(P('Private Vault', S['h2']))
    story.append(P(
        'Users have a personal encrypted vault for files they want to store for '
        'themselves. Vault files use a self-derived key — no recipient needed. '
        'The key is derived from the user\'s own private key with a dedicated label:',
        S['body']))
    story.append(code_block(
        '// Self-encryption — only the key owner can decrypt\n'
        'vaultKey = HKDF-SHA256(ourPrivateKey, "x1-bookmark-v1", 32)\n'
        'cid = uploadToIPFS(AES-256-GCM.encrypt(vaultKey, iv, fileBytes))',
        S))

    for item in [
        'Files are content-addressed by CID — the same plaintext always produces the same IPFS address, but the ciphertext is randomised by the IV.',
        'The IPFS node vault.x1.xyz sees: (a) random-looking bytes, (b) no key, (c) no identity of uploader.',
        'Files persist on IPFS permanently after pinning. Chat UI shows them only for the session — the relay is ephemeral.',
        'Maximum file size: 50 MB per transfer.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §8 PAYMENTS
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('8', 'Payments: Native Crypto Transfers in Chat', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat integrates XNT (and SOL) payments directly into the messaging flow. '
        'A user types <font face="Courier" size="9">/pay 1.5 for the invoice</font> '
        'and the recipient receives a beautifully rendered payment card inside the '
        'encrypted conversation — with a direct link to the X1 block explorer.',
        S['body']))

    story.append(P('Payment Flow', S['h2']))
    pay_steps = [
        'User types /pay <amount> [optional memo] in the message box.',
        'xchat-payments.js parses the command and shows a confirmation modal with amount, recipient address, and memo.',
        'On confirmation, the wallet provider is called to sign and send a native SystemProgram.transfer transaction on X1.',
        'The transaction signature is polled until confirmed (every 4 seconds, 120-second timeout).',
        'A xchat-pay-v1 payload is built: { type, amount, memo, txSignature, fromWallet, toWallet, timestamp }.',
        'This payload is serialised as JSON and sent as a normal encrypted xChat message.',
        'The recipient decrypts the message and the UI renders a payment bubble with amount, memo, and explorer link.',
    ]
    for i, step in enumerate(pay_steps, 1):
        story.append(B(f'<b>Step {i}:</b> {step}', S['bullet']))

    story.append(SP(8))
    story.append(P('Privacy in Payments', S['h2']))
    for item in [
        '<b>No memo instruction on-chain:</b> The transaction is a bare SystemProgram.transfer — no data is written to the ledger beyond sender, receiver, and amount.',
        '<b>Payment details only in encrypted message:</b> The memo, timestamp, and intent are in the AES-GCM ciphertext — invisible to chain observers.',
        '<b>Recipient confirmation is private:</b> The read receipt and any reply travel through the same encrypted channel.',
        '<b>Explorer link is public:</b> The txSignature is posted to X1 Explorer, but the amount is on-chain anyway — the privacy win is the memo and the identity link.',
    ]:
        story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §9 VOICE AND VIDEO
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('9', 'Voice & Video Calls — WebRTC DTLS-SRTP', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat supports real-time encrypted voice and video calls using WebRTC. '
        'The media path is peer-to-peer — the relay server is only involved in '
        'signaling (SDP and ICE exchange), not in the media stream itself.',
        S['body']))

    story.append(P('Signaling Channel', S['h2']))
    story.append(P(
        'Call signals (offer, answer, ICE candidates) are sent via the existing '
        '/api/signal endpoint. Signal payloads are prefixed with XCHAT_CALL: and '
        'routed by wallet address. The relay delivers and forgets — no call state '
        'is retained.',
        S['body']))

    story.append(P('Media Encryption', S['h2']))
    story.append(P(
        'WebRTC mandates DTLS for the key exchange and SRTP for media encryption — '
        'both are built into every modern browser. DTLS negotiates a session key '
        'directly between the two peers (via STUN/ICE hole-punching). The relay '
        'never receives any media packet.',
        S['body']))

    story.append(P('ICE / NAT Traversal', S['h2']))
    for item in [
        'STUN servers (Google public STUN): used for NAT discovery. ~85% of consumer connections succeed without TURN.',
        'No TURN server in v1: this means ~15% of connections behind symmetric NAT will fail. TURN is planned for a future release.',
        'ICE restart: if the connection drops, WebRTC automatically attempts ICE restart before reporting failure.',
        '60-second call timeout: if the callee does not answer within 60 seconds, the call is automatically cancelled.',
    ]:
        story.append(B(item, S['bullet']))

    story.append(P('Call Controls', S['h2']))
    story.append(P(
        'In-call controls: mute/unmute audio, enable/disable video, mute speaker. '
        'Call duration is displayed live. The UI overlays incoming/outgoing call '
        'screens over the chat, with Web Audio API ringtones (no external audio files).',
        S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §10 SERVER ARCHITECTURE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('10', 'Server Architecture — The Thin Relay', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'The xChat server (server.js) is intentionally minimal. Its only job is to '
        'move opaque byte sequences from one WebSocket connection to another. It is '
        'implemented as a single Node.js file (~360 lines) using Express and the ws library.',
        S['body']))

    story.append(P('What the Server Stores', S['h2']))
    store_data = [
        ['Data Type',           'Where',          'Duration',        'Notes'],
        ['Public identity keys','identities.json','Persistent',      'Wallet → {stealthId, mlKemPub, signPub}'],
        ['Active WebSockets',   'In-memory Map',  'Until disconnect', 'Wallet address → WS handle'],
        ['Encrypted blobs',     'NOT stored',     'N/A',             'Forwarded immediately, never stored'],
        ['Message history',     'NOT stored',     'N/A',             'Relay has no database'],
        ['Private keys',        'NOT stored',     'N/A',             'Never sent to server'],
        ['Call signals',        'NOT stored',     'N/A',             'Forwarded immediately'],
    ]
    store_tbl = Table(store_data, colWidths=[doc_w*0.24, doc_w*0.18, doc_w*0.16, doc_w*0.42])
    store_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (2, 2), (2, -1), RED),
        ('TEXTCOLOR',     (2, 1), (2, 1), AMBER),
        ('TEXTCOLOR',     (0, 1), (0, -1), PURPLE_LIGHT),
        ('FONTNAME',      (0, 1), (-1, -1), 'Helvetica'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]))
    story.append(store_tbl)

    story.append(SP(8))
    story.append(P('Privacy Proxy', S['h2']))
    story.append(P(
        'The server includes a /api/proxy and /api/og endpoint that fetch external URLs '
        'on behalf of the client. This prevents the client from leaking its IP address '
        'to third-party websites when generating link previews. The proxy strips all '
        'known tracking parameters (UTM, fbclid, gclid, msclkid, etc.) before fetching.',
        S['body']))

    story.append(P('Server Endpoints', S['h2']))
    ep_data = [
        ['Endpoint',                  'Method',   'Purpose'],
        ['/ws?wallet=<addr>',         'WS',       'Real-time relay connection (one per wallet)'],
        ['/api/relay',                'POST',     'Forward encrypted blob to recipient'],
        ['/api/identity',             'POST/GET', 'Register and look up stealthId by wallet'],
        ['/api/signal',               'POST',     'Forward call signaling (SDP/ICE)'],
        ['/api/og?url=…',             'GET',      'Privacy-proxied Open Graph metadata'],
        ['/api/proxy?url=…',          'GET',      'Privacy proxy for client URL fetches'],
        ['/ (static)',                'GET',      'Serve index.html + JS/CSS/SVG assets'],
    ]
    ep_tbl = Table(ep_data, colWidths=[doc_w*0.32, doc_w*0.12, doc_w*0.56])
    ep_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (0, 1), (0, -1), CODE_FG),
        ('FONTNAME',      (0, 1), (0, -1), 'Courier'),
        ('FONTNAME',      (1, 1), (-1, -1), 'Helvetica'),
        ('FONTSIZE',      (0, 1), (-1, -1), 8),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('TOPPADDING',    (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]))
    story.append(ep_tbl)
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §11 COMPARISON
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('11', 'Comparison with Other Messaging Platforms', S, doc_w))
    story.append(SP(8))

    story.append(P('vs. Signal', S['h2']))
    story.append(P(
        'Signal is the gold standard for consumer end-to-end encrypted messaging. It uses '
        'the Double Ratchet Algorithm with X3DH for key exchange and AES-256-CBC/GCM for '
        'encryption. However, Signal requires a phone number for registration, stores '
        'sealed sender metadata, requires trust in Signal\'s centralised servers, and '
        'does not use post-quantum cryptography. Signal has announced plans for PQC '
        '(PQXDH using CRYSTALS-Kyber) but implementation is partial and not yet covering '
        'all message paths. Signal has no blockchain integration and no payments.',
        S['body']))

    story.append(P('vs. Telegram', S['h2']))
    story.append(P(
        'Telegram\'s default conversations are not end-to-end encrypted — they are '
        'server-encrypted, meaning Telegram holds the keys. Secret Chats are E2E '
        'using MTProto 2.0 (Diffie-Hellman + AES-256-IGE), but they are not '
        'forward-secret in the per-message sense, require a phone number, store '
        'extensive metadata on Telegram\'s servers, and have no quantum resistance. '
        'Telegram\'s business model involves selling premium features and has no '
        'blockchain or crypto-native integration.',
        S['body']))

    story.append(P('vs. WhatsApp', S['h2']))
    story.append(P(
        'WhatsApp uses the Signal Protocol for E2E encryption of messages. However, '
        'Meta (its owner) has access to extensive metadata including the social graph, '
        'timestamps, frequency, location data, and device identifiers. WhatsApp requires '
        'a phone number and is a closed-source, centralised system with no quantum '
        'resistance and no crypto payments.',
        S['body']))

    story.append(P('vs. Matrix / Element', S['h2']))
    story.append(P(
        'Matrix is an open federated protocol with E2E encryption via the Megolm ratchet. '
        'It is closer in spirit to xChat in its decentralisation goals, but federation '
        'means metadata (who talks to whom, room membership, timestamps) leaks across '
        'homeservers. Matrix requires an account on a homeserver (email or similar). '
        'There is no post-quantum support, no blockchain identity, and no payments.',
        S['body']))

    story.append(P('vs. Warpcast / Farcaster', S['h2']))
    story.append(P(
        'Farcaster is a decentralised social protocol with wallet-native identity. '
        'Direct messages (DMs) are a relatively recent addition and use NIP-44 '
        '(secp256k1 ECDH + ChaCha20). They lack post-quantum security, per-message '
        'forward secrecy, and integrated payments. Social posts are public by design. '
        'xChat is purpose-built for private 1:1 communication where Farcaster is '
        'primarily a public social network.',
        S['body']))

    story.append(SP(8))
    story.append(P('<b>Extended Feature Comparison Matrix</b>', S['h3']))
    ext_data = [
        ['Feature',                   'Signal', 'Telegram', 'WhatsApp', 'Matrix', 'Farcaster DM', 'xChat PQ'],
        ['E2E encryption default',    '✓',      '✗',        '✓',        '✓',      '✓',            '✓'],
        ['Post-quantum crypto',       'Partial','✗',        '✗',        '✗',      '✗',            '✓ Full'],
        ['Per-message fwd secrecy',   '✓',      '✗',        '✓',        '✓',      '✗',            '✓'],
        ['No phone/email required',   '✗',      '✗',        '✗',        '✗',      '✓',            '✓'],
        ['Wallet-native identity',    '✗',      '✗',        '✗',        '✗',      '✓',            '✓'],
        ['On-chain identity anchor',  '✗',      '✗',        '✗',        '✗',      '✓',            '✓ PDA'],
        ['No server key storage',     '✗',      '✗',        '✗',        '✗',      '✗',            '✓'],
        ['No metadata at server',     '~',      '✗',        '✗',        '~',      '~',            '✓'],
        ['Integrated payments',       '✗',      '✗',        '✗',        '✗',      '✗',            '✓'],
        ['E2E file transfer',         '✓',      '✗',        '✓',        '~',      '✗',            '✓ IPFS'],
        ['Voice/video calls',         '✓',      '✓',        '✓',        '✓',      '✗',            '✓ WebRTC'],
        ['Private vault',             '✗',      '✗',        '✗',        '✗',      '✗',            '✓'],
        ['Open source',               '✓',      'Partial',  '✗',        '✓',      '✓',            '✓'],
        ['Tracking param removal',    '✗',      '✗',        '✗',        '✗',      '✗',            '✓'],
    ]
    ext_tbl = Table(ext_data, colWidths=[doc_w*0.26, doc_w*0.09, doc_w*0.10, doc_w*0.11, doc_w*0.09, doc_w*0.13, doc_w*0.22])
    ext_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 7),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_MID),
        ('FONTNAME',      (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 1), (-1, -1), 7),
        ('GRID',          (0, 0), (-1, -1), 0.3, GREY_DARK),
        ('ALIGN',         (1, 0), (-1, -1), 'CENTER'),
        ('TOPPADDING',    (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING',   (0, 0), (-1, -1), 4),
        # xChat column highlighted
        ('BACKGROUND',    (6, 1), (6, -1), PURPLE_DIM),
        ('TEXTCOLOR',     (6, 1), (6, -1), PURPLE_LIGHT),
        ('FONTNAME',      (6, 1), (6, -1), 'Helvetica-Bold'),
        ('FONTSIZE',      (6, 0), (6, -1), 7),
    ]))
    story.append(ext_tbl)
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §12 PRIVACY MODEL
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('12', 'Privacy Model — What Leaks and What Doesn\'t', S, doc_w))
    story.append(SP(8))

    priv_data = [
        ['Observer',        'Can See',                                              'Cannot See'],
        ['Relay Server',    'Wallet addresses (for routing)\nEncrypted blobs\nTimestamp of relay\nRecipient online/offline status',
                            'Message content\nFile content\nSender identity (only encrypted stealthId)\nPayment details\nCall content'],
        ['X1 Blockchain',   'Transaction: wallet paid fee\nStealthId (32-byte hash)\nkey_hash (32-byte hash)\nAnchoring timestamp',
                            'Wallet↔StealthId link\nML-KEM public key\nSign public key\nAny message or file'],
        ['IPFS (vault.x1.xyz)', 'Ciphertext (random-looking bytes)\nCID (content hash)\nUpload timestamp',
                            'File content\nFile name\nUploader identity\nDecryption key'],
        ['Network Observer\n(passive)',
                            'Sender/recipient IP (if not VPN)\nMessage size (approximate)\nTiming (frequency, when)',
                            'Content\nFile content\nIdentity beyond IP'],
        ['Contact / Peer',  'Your wallet address\nYour stealthId (you shared it)\nYour ML-KEM public key\nYour Ed25519 public key\nMessage content (you decrypted for them)',
                            'Your private keys\nYour other conversations\nYour vault files\nPayments to others'],
    ]
    priv_tbl = Table(priv_data, colWidths=[doc_w*0.20, doc_w*0.40, doc_w*0.40])
    priv_tbl.setStyle(TableStyle([
        ('BACKGROUND',    (0, 0), (-1, 0), PURPLE),
        ('TEXTCOLOR',     (0, 0), (-1, 0), WHITE),
        ('FONTNAME',      (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 0), (-1, 0), 8),
        ('ROWBACKGROUNDS',(0, 1), (-1, -1), [HexColor('#131318'), HexColor('#1a1a1f')]),
        ('TEXTCOLOR',     (0, 1), (-1, -1), TBL_LIGHT),
        ('TEXTCOLOR',     (0, 1), (0, -1), PURPLE_LIGHT),
        ('TEXTCOLOR',     (1, 1), (1, -1), AMBER),
        ('TEXTCOLOR',     (2, 1), (2, -1), GREEN),
        ('FONTNAME',      (0, 1), (-1, -1), 'Helvetica'),
        ('FONTNAME',      (0, 1), (0, -1), 'Helvetica-Bold'),
        ('FONTSIZE',      (0, 1), (-1, -1), 7.5),
        ('GRID',          (0, 0), (-1, -1), 0.4, GREY_DARK),
        ('VALIGN',        (0, 0), (-1, -1), 'TOP'),
        ('TOPPADDING',    (0, 0), (-1, -1), 5),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
        ('LEFTPADDING',   (0, 0), (-1, -1), 6),
    ]))
    story.append(priv_tbl)

    story.append(SP(8))
    story.append(InfoBox('KNOWN LIMITATION',
        'Wallet addresses are used for WebSocket routing — the relay knows sender and recipient wallet addresses.',
        doc_w, AMBER))
    story.append(SP(4))
    story.append(InfoBox('PLANNED FIX',
        'Route by stealthId only (v2 roadmap) — eliminates wallet address visibility at the relay level.',
        doc_w, GREEN))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §13 QUANTUM THREAT
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('13', 'Quantum Threat Landscape & Why It Matters Now', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'The threat of quantum computing to cryptography is not a distant concern. '
        'In August 2024, NIST finalised the first three post-quantum cryptographic '
        'standards: FIPS 203 (ML-KEM, based on CRYSTALS-Kyber), FIPS 204 (ML-DSA, '
        'based on CRYSTALS-Dilithium), and FIPS 205 (SLH-DSA, based on SPHINCS+). '
        'These standards exist because NIST, NSA, and CISA have collectively '
        'assessed that quantum computers capable of breaking RSA-2048 and ECDH-P256 '
        'are achievable within this decade.',
        S['body']))

    story.append(P('"Harvest Now, Decrypt Later"', S['h2']))
    story.append(P(
        'The most immediate threat is not a quantum computer that can break crypto '
        'today — it is the adversary who is recording encrypted traffic today with '
        'the intent to decrypt it when quantum hardware becomes available. Nation-state '
        'intelligence agencies have the resources and motivation to run such collection '
        'programmes. For long-lived secrets (diplomatic communications, medical records, '
        'financial agreements), data encrypted with ECDH in 2024 could be broken in 2030–2035.',
        S['body']))

    story.append(P('Why Messaging Needs PQC First', S['h2']))
    for item in [
        'Messages are often the most sensitive data a person generates. A conversation about business strategy, legal matters, or personal relationships can have consequences lasting decades.',
        'Forward secrecy is necessary but not sufficient: Signal\'s per-session keys protect individual sessions, but a quantum attacker who recorded the KEM ciphertext can recover the session key offline.',
        'ML-KEM-768 provides NIST Level 3 security (approximately equivalent to AES-192 post-quantum) — well beyond what is needed for the next 30 years.',
        'The lattice problems underlying ML-KEM (Module Learning With Errors) have been studied since 2005 and have resisted both classical and quantum attacks.',
        'Migrating after the fact is hard: if your message history exists somewhere encrypted with ECDH, it is already harvested. The time to switch is before the quantum computer arrives.',
    ]:
        story.append(B(item, S['bullet']))

    story.append(SP(8))
    story.append(P('xChat PQ\'s Quantum Posture', S['h2']))
    story.append(P(
        'xChat uses ML-KEM-768 as the sole key exchange mechanism — there is no '
        '"classical fallback" that could be exploited. The symmetric encryption '
        '(AES-256-GCM) and hash functions (SHA-256 via HKDF and HMAC) are '
        'quantum-resistant by design: Grover\'s algorithm halves the effective key '
        'length, but 256-bit AES still provides 128-bit post-quantum security — '
        'computationally infeasible for any foreseeable adversary. Ed25519 signatures '
        'are used only for authentication within the encrypted payload; an attacker '
        'who can forge Ed25519 signatures would still not be able to decrypt messages.',
        S['body']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §14 TECHNICAL SIGNIFICANCE
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('14', 'Technical Significance & Innovation', S, doc_w))
    story.append(SP(8))

    innovations = [
        ('First-of-Kind PQ + Blockchain Chat',
         'No other production messaging system combines NIST FIPS 203 ML-KEM-768 with '
         'blockchain-anchored identity and a zero-storage relay. Each component exists '
         'in isolation in research, but xChat PQ delivers them as a coherent, usable product.'),
        ('Browser-Native PQ Crypto',
         'The entire cryptographic stack runs in the browser with no browser extensions '
         'or native binaries. The noble cryptography libraries provide pure-JavaScript '
         'implementations of ML-KEM-768, Ed25519, HKDF, and AES-GCM that are '
         'auditable and dependency-minimal. This means any user with a modern browser '
         'and a wallet extension can use post-quantum encryption with zero setup.'),
        ('Key Derivation from Wallet Signature',
         'Deriving ML-KEM and Ed25519 keypairs from a wallet signature via HKDF is '
         'novel. It eliminates key registration, key backup, and key recovery problems '
         'that plague other messaging systems. The wallet IS the key. No separate '
         '"encryption key backup" phrase is needed.'),
        ('Stealth Identity without ZK Proofs',
         'xChat achieves wallet-unlinkable identity using only hash functions and HKDF — '
         'no zero-knowledge proofs, no ring signatures, no complex on-chain logic. '
         'The construction is elegant: SHA-256(ML-KEM pubkey) is the identity. '
         'Its pre-image is the ML-KEM public key. Its pre-pre-image is the wallet '
         'signature. Each step is a one-way function.'),
        ('Per-Message Forward Secrecy with PQC',
         'Achieving per-message forward secrecy with post-quantum algorithms is harder '
         'than with ECDH because ML-KEM ciphertext (1088 bytes) is 17× larger than '
         'ECDH. xChat accepts this overhead in exchange for true per-message forward '
         'secrecy — each message derives a fresh shared secret and reveals nothing '
         'about any other message.'),
        ('Privacy Proxy Built Into Relay',
         'The link-preview proxy strips tracking parameters and fetches external URLs '
         'server-side. This prevents the client from leaking its IP address to any '
         'third-party website through a simple message containing a URL — an attack '
         'vector that many messaging apps leave open.'),
        ('Integrated Payment Channel',
         'Treating a chat conversation as a payment channel — where /pay sends '
         'a real cryptocurrency transfer with a receipt inside the encrypted message '
         'thread — is a primitive that has not existed in any mainstream messaging '
         'application. It makes xChat the native communication and financial '
         'infrastructure for crypto-native users.'),
    ]
    for title, desc in innovations:
        story.append(KeepTogether([
            P(title, S['h3']),
            P(desc, S['body']),
            SP(4),
        ]))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §15 ROADMAP
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('15', 'Roadmap & Future Development', S, doc_w))
    story.append(SP(8))

    roadmap = [
        ('v1.0 — Current (Testnet)', '#22c55e', [
            'ML-KEM-768 + Ed25519 + AES-256-GCM end-to-end encryption',
            'On-chain identity anchor (PDA) on X1 testnet',
            'WebRTC voice &amp; video calls',
            'E2E IPFS file transfer and personal vault',
            'Integrated XNT payments with /pay command',
            'Link previews with tracking-param stripping proxy',
            'Message reactions, starring, pinning, reply-quoting',
            'Read receipts and typing indicators',
        ]),
        ('v1.5 — Near Term', '#f59e0b', [
            'Route by stealthId instead of wallet address (eliminates last relay metadata leak)',
            'TURN server integration (~15% of users behind symmetric NAT)',
            'Group chat with threshold ML-KEM key distribution',
            'Mobile PWA (Progressive Web App) support',
            'X1 mainnet launch',
        ]),
        ('v2.0 — Medium Term', '#a78bfa', [
            'ML-DSA (FIPS 204) message signing (replace Ed25519 for full PQ signing)',
            'Decentralised relay network — multiple operators, no single relay point of failure',
            'Multi-device support with device key attestation',
            'Message search (client-side, encrypted index)',
            'Scheduled messages and automated payment requests',
        ]),
        ('v3.0 — Long Term', '#9ca3af', [
            'Decentralised relay via libp2p (no central server at all)',
            'Onion routing for IP-level anonymity',
            'DAO governance of relay infrastructure',
            'Cross-chain identity (Ethereum, Cosmos, Bitcoin via Taproot)',
            'Confidential group payments (threshold encryption)',
        ]),
    ]

    for phase, color_hex, items in roadmap:
        story.append(SP(4))
        story.append(P(f'<font color="{color_hex}"><b>{phase}</b></font>', S['h2']))
        for item in items:
            story.append(B(item, S['bullet']))
    story.append(PageBreak())

    # ════════════════════════════════════════════════════════════════════════
    # §16 CONCLUSION
    # ════════════════════════════════════════════════════════════════════════

    story.append(banner('16', 'Conclusion', S, doc_w))
    story.append(SP(8))
    story.append(P(
        'xChat PQ represents a step-change in the state of the art for private digital '
        'communication. It is the only messaging system that simultaneously achieves '
        'post-quantum forward secrecy, blockchain-anchored identity that is unlinkable '
        'to a wallet address, a zero-knowledge relay server, and integrated cryptocurrency '
        'payments — all in a browser-native application that requires no registration '
        'beyond connecting a wallet.',
        S['body']))
    story.append(SP(6))
    story.append(P(
        'The technical architecture is built on a foundation of formally standardised '
        'cryptographic primitives (NIST FIPS 203, RFC 8032, RFC 5869, NIST SP 800-38D) '
        'with no proprietary algorithms and no closed-source components. The entire '
        'codebase is readable and auditable.',
        S['body']))
    story.append(SP(6))
    story.append(P(
        'The significance of this project extends beyond its immediate user base. It '
        'demonstrates that post-quantum cryptography is deployable today at the consumer '
        'layer, without requiring hardware changes, browser extensions, or expert users. '
        'The noble cryptography library ecosystem, combined with modern browser APIs, '
        'makes the full NIST PQC suite accessible in pure JavaScript with sub-second '
        'performance. This proof-of-concept should inspire wider adoption of PQC across '
        'the Web3 and broader internet ecosystem.',
        S['body']))
    story.append(SP(6))
    story.append(P(
        'The convergence of quantum computing, blockchain identity, and privacy-preserving '
        'communication creates an urgent need for exactly what xChat PQ provides. The '
        'window in which "harvest now, decrypt later" attacks can be mitigated by '
        'adopting PQC is open now. xChat PQ is designed to be that mitigation — '
        'available today, running in a browser tab, requiring nothing but a wallet.',
        S['body']))
    story.append(SP(12))
    story.append(HR(color=PURPLE, thickness=2))
    story.append(SP(8))

    # Final info boxes
    final_data = [
        [
            'Live Application',
            'https://193.34.212.186:9443\nX1 Testnet · Browser-native · No registration',
        ],
        [
            'Cryptographic Stack',
            'ML-KEM-768 (FIPS 203) · Ed25519 (RFC 8032)\nAES-256-GCM · HKDF-SHA256 (RFC 5869)',
        ],
        [
            'On-Chain Program',
            'EWNGaAyEVDWFGTa71qR54eJXRp6CoufuE4hfCkmKz2Jc\nX1 Testnet · Anchor Framework',
        ],
        [
            'Libraries',
            '@noble/post-quantum · @noble/curves · @noble/hashes\n@noble/ciphers · @solana/web3.js',
        ],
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
        title='xChat PQ — Technical White Paper',
        author='xChat PQ Project',
        subject='Post-Quantum Encrypted Chat on X1 Blockchain',
        creator='ReportLab / xChat PQ',
    )

    story = build_story(styles, DOC_W)

    # First page uses the cover footer; subsequent pages use header+footer
    doc.build(
        story,
        onFirstPage=make_cover_footer,
        onLaterPages=make_header_footer,
    )
    print(f'PDF written to: {OUTPUT}')


if __name__ == '__main__':
    main()
