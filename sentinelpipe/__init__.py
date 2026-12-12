"""
SentinelPipe - AI-Assisted Secret Leak & Software Supply-Chain Scanner for CI/CD Pipelines.

Module map (matches Chapter 4 of the project report):
    Module 1  cli.py, gitutils.py       Git / CI integration layer
    Module 2  secret_scanner.py         Secret detection engine (regex + Shannon entropy)
    Module 3  dependency_scanner.py     Supply-chain scanner (OSV.dev + typosquat)
    Module 4  risk_engine.py            Risk scoring & build decision engine
    Module 5  database.py, dashboard.py, reports.py   Audit dashboard & reporting
    Shared    config.py, entropy.py
"""

__version__ = "1.1.0"
