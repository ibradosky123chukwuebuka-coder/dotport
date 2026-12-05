from setuptools import setup

setup(
    name="dotport",
    version="0.2.0",
    py_modules=["dotport"],
    entry_points={"console_scripts": ["dotport = dotport:main"]},
    python_requires=">=3.7",
    description="TCP port scanner with stealth-friendly pacing",
)
