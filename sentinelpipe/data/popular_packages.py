"""
Baseline of well-known package names = the likely impersonation targets for
typosquatting. Extend it without touching code via "extra_popular_packages" in
sentinelpipe.config.json.
"""

POPULAR_PYPI = {
    "requests", "numpy", "pandas", "flask", "django", "scipy", "pytest", "boto3", "urllib3",
    "setuptools", "pip", "wheel", "six", "click", "sqlalchemy", "pyyaml", "jinja2",
    "cryptography", "certifi", "idna", "matplotlib", "pillow", "beautifulsoup4", "selenium",
    "scikit-learn", "tensorflow", "torch", "fastapi", "uvicorn", "gunicorn", "celery", "redis",
    "pymongo", "psycopg2", "paramiko", "docker", "kubernetes", "gitpython", "colorama",
}

POPULAR_NPM = {
    "react", "react-dom", "express", "lodash", "axios", "webpack", "babel", "typescript",
    "eslint", "jest", "vue", "angular", "next", "chalk", "commander", "moment", "dotenv",
    "cors", "body-parser", "mongoose", "socket.io", "jquery", "bootstrap", "redux",
    "prettier", "nodemon", "yargs", "uuid", "async", "request", "underscore",
}
