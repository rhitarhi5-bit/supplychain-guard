
import streamlit as st
import urllib.request
from html.parser import HTMLParser

# Configuration
REGISTRY_URL = "http://registry:8080"

# Configuration de la page
st.set_page_config(
    page_title="SupplyGuard",
    page_icon="🔐",
    layout="centered"
)

# Titre
st.title("SupplyGuard")
st.write("Gestion du registre privé de packages Python")

st.divider()

# Classe pour récupérer les noms des packages
class PackageParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.packages = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for name, value in attrs:
                if name == "href":
                    package = value.strip("/").split("/")[-1]

                    if package:
                        self.packages.append(package)


# Section des packages
st.subheader("Packages disponibles")

if st.button("Afficher les packages"):

    try:
        # Connexion au registre privé
        url = REGISTRY_URL + "/simple/"

        response = urllib.request.urlopen(url, timeout=5)

        # Lecture du contenu HTML
        html = response.read().decode("utf-8")

        # Extraction des noms des packages
        parser = PackageParser()
        parser.feed(html)

        packages = sorted(set(parser.packages))

        # Affichage des résultats
        if packages:
            st.success(
                f"{len(packages)} package(s) disponible(s)"
            )

            for package in packages:
                st.write(f"- {package}")

        else:
            st.info("Aucun package trouvé dans le registre.")

    except Exception as e:
        st.error(f"Erreur de connexion au registre : {e}")
