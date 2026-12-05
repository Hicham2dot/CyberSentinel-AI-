"""configuration du produit : un seul endroit pour les url et les seuils"""

import os

from dotenv import load_dotenv

load_dotenv()

ELASTIC_URL = os.getenv("ELASTIC_URL","http://localhost:9200")
AUTH_INDEX = os.getenv("AUTH_INDEX","cybersentinel-auth")

"""régle de détection du brute force """
BRUTEFORCE_THRESHOLD = int(os.getenv("BRUTEFORCE_THRESHOLD", "5"))
BRUTEFORCE_WINDOW_MINUTES = int(os.getenv("BRUTEFORCE_WINDOW_MINUTES", "5"))

