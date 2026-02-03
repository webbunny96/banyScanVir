"""
Setup файл для BanyScanVir
"""

from setuptools import setup, find_packages
from pathlib import Path

# Читаємо README для опису
readme_file = Path(__file__).parent / "README.md"
long_description = readme_file.read_text(encoding='utf-8') if readme_file.exists() else ""

# Читаємо requirements.txt
requirements_file = Path(__file__).parent / "requirements.txt"
requirements = []
if requirements_file.exists():
    requirements = [
        line.strip() 
        for line in requirements_file.read_text(encoding='utf-8').splitlines()
        if line.strip() and not line.startswith('#')
    ]

setup(
    name="bany-scan-vir",
    version="1.0.0",
    author="BanyScanVir Team",
    description="Forensic-сканер для виявлення прихованих криптомайнерів у Windows",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/yourusername/BanyScanVir",
    packages=find_packages(exclude=['tests', 'docs', 'legacy', 'venv', '__pycache__']),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: System :: Monitoring",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: Microsoft :: Windows",
    ],
    python_requires=">=3.10",
    install_requires=requirements,
    entry_points={
        'console_scripts': [
            'bany-scan-vir=main:main',
        ],
    },
    include_package_data=True,
    zip_safe=False,
)

