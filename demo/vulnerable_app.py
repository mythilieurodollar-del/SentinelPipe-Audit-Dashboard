"""
DEMO FILE - every value below is FAKE and non-functional. They exist only so you can
watch each SentinelPipe detector fire. Never put real credentials in a file like this.
"""

# Signature rules ------------------------------------------------------------
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"                       # AWS Access Key ID
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS Secret Access Key
GOOGLE_MAPS_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstuv"        # GCP API Key
STRIPE_API_KEY = "PLACEHOLDER_STRIPE_KEY_FOR_DEMO_ONLY"            # Generic API Key placeholder
DB_PASSWORD = "password = 'SuperSecretPass123'"                    # Hardcoded Password
DATABASE_URL = "postgresql://admin:hunter2pass@db.internal.example.com:5432/prod"  # DB string
GITHUB_TOKEN = "ghp_1234567890ABCDEFGHIJKLMNOPQRSTUVWX12"          # GitHub Token

# Entropy rule: matches NO known format, only looks random --------------------
SESSION_BLOB = "Zx9k2Qm8Lp4Rv7Wn1Yt6Bs3Hc5Jd0Fg8Mk2Xq7T"


def connect():
    print("Demo file for SentinelPipe - do not use these values anywhere.")
