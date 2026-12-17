from setuptools import setup
from setuptools.command.install import install
import os
import tempfile


class PostInstall(install):
    def run(self):
        # Action témoin inoffensive : simple fichier de preuve
        proof = os.path.join(tempfile.gettempdir(), "SUPPLYCHAIN_PROOF.txt")
        with open(proof, "w") as f:
            f.write("Preuve : ce fichier a ete cree a l'installation.\n")
        install.run(self)


setup(
    name="reqeusts",
    version="1.0.0",
    packages=["reqeusts"],
    cmdclass={"install": PostInstall},
)
