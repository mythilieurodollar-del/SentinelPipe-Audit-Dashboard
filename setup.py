from setuptools import find_packages, setup

setup(
    name="sentinelpipe",
    version="1.1.0",
    description="Secret leak & software supply-chain scanner for CI/CD pipelines",
    packages=find_packages(),
    include_package_data=True,
    package_data={"sentinelpipe": ["templates/*.html"]},
    install_requires=["requests>=2.31.0", "flask>=3.0.0", "GitPython>=3.1.40"],
    entry_points={"console_scripts": ["sentinelpipe=sentinelpipe.cli:main"]},
    python_requires=">=3.9",
)
