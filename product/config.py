"""configuration du produit : un seul endroit pour les url et les seuils"""

import os

from dotenv import load_dotenv

load_dotenv()

ELASTIC_URL = os.getenv("ELASTIC_URL","http://localhost:9200")
AUTH_INDEX = os.getenv("AUTH_INDEX","cybersentinel-auth")

"""régle de détection du brute force """
BRUTEFORCE_THRESHOLD = int(os.getenv("BRUTEFORCE_THRESHOLD",5))
BRUTEFORCE_WINDOW_MINUTES = int(os.getenv("BRUTEFORCE_WINDOW_MINUTES",5))

# RAG : embeddings (Ollama) et base vectorielle (PostgreSQL + pgvector)
OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")
POSTGRES_URL = os.getenv("POSTGRES_URL")
# Nombre de morceaux renvoyés par une recherche
RAG_TOP_K = int(os.getenv("RAG_TOP_K", "3"))

# LLM local via Ollama (même serveur que les embeddings : OLLAMA_URL)
LLM_MODEL = os.getenv("LLM_MODEL", "qwen3:4b-instruct")
LLM_TIMEOUT_SECONDS = int(os.getenv("LLM_TIMEOUT_SECONDS", "600"))
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "600"))

# Host agent : secret partagé pour signer les ordres (HMAC) et fichier des machines
HOST_AGENT_SECRET = os.getenv("HOST_AGENT_SECRET", "")
HOSTS_FILE = os.getenv("HOSTS_FILE", "hosts.yml")


# Dossier où sont écrits les rapports d'incident
REPORTS_DIR = os.getenv("REPORTS_DIR", "reports")

# Threat Intelligence (J11)
VT_API_KEY = os.getenv("VT_API_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
REPUTATION_CACHE_HOURS = int(os.getenv("REPUTATION_CACHE_HOURS", "24"))
MALICIOUS_MIN_ENGINES = int(os.getenv("MALICIOUS_MIN_ENGINES", "3"))
INTEL_TIMEOUT_SECONDS = int(os.getenv("INTEL_TIMEOUT_SECONDS", "20"))