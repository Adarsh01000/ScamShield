"""
ScamShield AI — Dark Cybersecurity SaaS Design System
Inspired by Spotify (navigation & interaction), Linear (minimalism),
Shopify (structured cards), and Stripe (data & status clarity).
"""

THEME_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

    :root {
        --bg-canvas: #09090B;
        --bg-surface: #111114;
        --bg-elevated: #18181B;
        --bg-hover: #222226;
        --border-hairline: rgba(255, 255, 255, 0.08);
        --border-strong: rgba(255, 255, 255, 0.16);

        --text-primary: #F4F4F5;
        --text-secondary: #A1A1AA;
        --text-muted: #71717A;

        --safe: #10B981;
        --safe-bg: rgba(16, 185, 129, 0.10);
        --safe-border: rgba(16, 185, 129, 0.30);

        --warn: #F59E0B;
        --warn-bg: rgba(245, 158, 11, 0.10);
        --warn-border: rgba(245, 158, 11, 0.30);

        --danger: #EF4444;
        --danger-bg: rgba(239, 68, 68, 0.10);
        --danger-border: rgba(239, 68, 68, 0.30);

        --accent: #38BDF8;
        --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
        --radius-sm: 8px;
        --radius-md: 12px;
        --radius-lg: 16px;
        --radius-pill: 9999px;
    }

    html, body, .stApp {
        background-color: var(--bg-canvas) !important;
        color: var(--text-primary) !important;
        font-family: var(--font-sans) !important;
        -webkit-font-smoothing: antialiased;
    }

    /* Hide default Streamlit header chrome while keeping sidebar toggle */
    header[data-testid="stHeader"] {
        background-color: rgba(9, 9, 11, 0.85) !important;
        backdrop-filter: blur(12px);
        border-bottom: 1px solid var(--border-hairline);
    }

    /* Accessibility focus ring */
    button:focus-visible, input:focus-visible, textarea:focus-visible, [tabindex="0"]:focus-visible {
        outline: 2px solid var(--safe) !important;
        outline-offset: 2px !important;
    }

    /* Spotify-inspired Left Sidebar */
    section[data-testid="stSidebar"] {
        background-color: var(--bg-surface) !important;
        border-right: 1px solid var(--border-hairline) !important;
        padding-top: 0.75rem !important;
    }
    section[data-testid="stSidebar"] * {
        color: var(--text-primary) !important;
    }

    /* Sidebar Radio Navigation as Clean Pill Items */
    section[data-testid="stSidebar"] div[role="radiogroup"] {
        gap: 4px !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label {
        background-color: transparent !important;
        border: 1px solid transparent !important;
        border-radius: var(--radius-sm) !important;
        padding: 8px 12px !important;
        margin: 0 !important;
        transition: background-color 0.15s ease, border-color 0.15s ease !important;
        cursor: pointer !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label:hover {
        background-color: var(--bg-elevated) !important;
    }
    section[data-testid="stSidebar"] div[role="radiogroup"] label[data-checked="true"],
    section[data-testid="stSidebar"] div[role="radiogroup"] label:has(input:checked) {
        background-color: var(--bg-elevated) !important;
        border-color: var(--border-strong) !important;
        font-weight: 600 !important;
    }

    /* Hero / Landing Banner */
    .ss-hero {
        background: linear-gradient(135deg, rgba(24, 24, 27, 0.95) 0%, rgba(17, 17, 20, 0.98) 100%);
        border: 1px solid var(--border-hairline);
        border-radius: var(--radius-lg);
        padding: 28px 32px;
        margin-bottom: 24px;
    }
    .ss-eyebrow {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        font-family: var(--font-mono);
        font-size: 0.74rem;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: var(--safe);
        background: var(--safe-bg);
        border: 1px solid var(--safe-border);
        border-radius: var(--radius-pill);
        padding: 4px 12px;
        margin-bottom: 14px;
    }
    .ss-hero-title {
        font-size: 2.2rem;
        font-weight: 700;
        letter-spacing: -0.03em;
        line-height: 1.15;
        color: var(--text-primary);
        margin: 0 0 10px 0;
    }
    .ss-hero-sub {
        font-size: 1rem;
        line-height: 1.6;
        color: var(--text-secondary);
        max-width: 780px;
        margin-bottom: 18px;
    }
    .ss-pill-row {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
    }
    .ss-meta-pill {
        background: var(--bg-canvas);
        border: 1px solid var(--border-hairline);
        border-radius: var(--radius-pill);
        padding: 5px 12px;
        font-family: var(--font-mono);
        font-size: 0.74rem;
        color: var(--text-secondary);
    }
    .ss-meta-pill b {
        color: var(--text-primary);
    }

    /* Shopify-structured Cards */
    .ss-card {
        background-color: var(--bg-surface);
        border: 1px solid var(--border-hairline);
        border-radius: var(--radius-md);
        padding: 20px 24px;
        margin-bottom: 16px;
    }
    .ss-card-title {
        font-size: 1.05rem;
        font-weight: 600;
        letter-spacing: -0.01em;
        color: var(--text-primary);
        margin-bottom: 6px;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    .ss-card-sub {
        font-size: 0.88rem;
        color: var(--text-secondary);
        line-height: 1.5;
        margin-bottom: 12px;
    }

    /* Stripe-clear Status Banners */
    .ss-verdict {
        border-radius: var(--radius-md);
        padding: 20px 24px;
        margin-bottom: 20px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 16px;
    }
    .ss-verdict-safe {
        background: var(--safe-bg);
        border: 1px solid var(--safe-border);
    }
    .ss-verdict-warn {
        background: var(--warn-bg);
        border: 1px solid var(--warn-border);
    }
    .ss-verdict-danger {
        background: var(--danger-bg);
        border: 1px solid var(--danger-border);
    }

    /* Buttons */
    .stButton > button[kind="primary"], button[kind="primary"] {
        background-color: var(--safe) !important;
        color: #052E16 !important;
        border: 1px solid var(--safe) !important;
        border-radius: var(--radius-sm) !important;
        font-weight: 600 !important;
        font-size: 0.9rem !important;
        min-height: 42px !important;
        transition: filter 0.15s ease, transform 0.1s ease !important;
    }
    .stButton > button[kind="primary"]:hover, button[kind="primary"]:hover {
        filter: brightness(1.08);
        transform: translateY(-1px);
    }
    .stButton > button[kind="secondary"], .stButton > button {
        background-color: var(--bg-elevated) !important;
        color: var(--text-primary) !important;
        border: 1px solid var(--border-strong) !important;
        border-radius: var(--radius-sm) !important;
        font-weight: 500 !important;
        font-size: 0.86rem !important;
        min-height: 40px !important;
        transition: background-color 0.15s ease, border-color 0.15s ease !important;
    }
    .stButton > button[kind="secondary"]:hover, .stButton > button:hover {
        background-color: var(--bg-hover) !important;
        border-color: rgba(255, 255, 255, 0.28) !important;
    }

    /* Inputs */
    .stTextInput input, .stTextArea textarea {
        background-color: var(--bg-surface) !important;
        border: 1px solid var(--border-strong) !important;
        border-radius: var(--radius-sm) !important;
        color: var(--text-primary) !important;
        font-family: var(--font-sans) !important;
        font-size: 0.92rem !important;
    }
    .stTextInput input:focus, .stTextArea textarea:focus {
        border-color: var(--safe) !important;
        box-shadow: 0 0 0 1px var(--safe) !important;
    }

    /* Metrics */
    [data-testid="stMetric"] {
        background-color: var(--bg-surface) !important;
        border: 1px solid var(--border-hairline) !important;
        border-radius: var(--radius-md) !important;
        padding: 14px 18px !important;
    }
    [data-testid="stMetricLabel"] {
        color: var(--text-muted) !important;
        font-family: var(--font-mono) !important;
        font-size: 0.72rem !important;
        text-transform: uppercase !important;
        letter-spacing: 0.06em !important;
    }
    [data-testid="stMetricValue"] {
        color: var(--text-primary) !important;
        font-size: 1.7rem !important;
        font-weight: 700 !important;
    }

    /* Expanders & DataFrames */
    .streamlit-expanderHeader {
        background-color: var(--bg-surface) !important;
        border: 1px solid var(--border-hairline) !important;
        border-radius: var(--radius-sm) !important;
        color: var(--text-primary) !important;
    }
    .streamlit-expanderContent {
        background-color: var(--bg-elevated) !important;
        border: 1px solid var(--border-hairline) !important;
        border-top: none !important;
        border-radius: 0 0 var(--radius-sm) var(--radius-sm) !important;
    }

    /* Responsive Mobile Layout */
    @media (max-width: 768px) {
        .ss-hero {
            padding: 18px 16px;
            border-radius: var(--radius-md);
        }
        .ss-hero-title {
            font-size: 1.55rem;
        }
        .ss-card {
            padding: 16px;
        }
        .ss-verdict {
            padding: 16px;
        }
    }
</style>
"""
