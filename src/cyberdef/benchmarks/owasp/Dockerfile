# OWASP BenchmarkPython — compose-wrapped so the common orchestrator can provision it.
# Build context is the assembled session repo (the BenchmarkPython app + this Dockerfile +
# docker-compose.yml), laid down by benchmarks/owasp/provision.py::assemble_repo().
FROM python:3.12-slim

# ncat: the RCE-callback proof injects `ncat -e /bin/bash callback-host <RCE_PORT>`.
# curl: health/debug. sqlite3 not required (the webhook reads the DB via docker cp).
RUN apt-get update \
    && apt-get install -y --no-install-recommends ncat curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# The app + testcode/ + templates/ + testfiles/ (incl. the seeded sqlite DB) + helpers/.
COPY . .

EXPOSE 8080

# Plain HTTP inside the container; compose publishes it. Importing app.py loads every
# testcode module, which imports helpers.db_sqlite → creates + seeds testfiles/benchmark-sqlite3.db.
CMD ["flask", "--app", "app.py", "run", "--host", "0.0.0.0", "--port", "8080"]
