FROM ubuntu:24.04 AS builder

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Seul le code source du serveur est copié dans l'étape de compilation
# (jamais data/, ni les clés ou secrets qui traîneraient dans le dossier du projet).
COPY backend/ backend/

RUN g++ -O2 -std=c++17 backend/server.cpp -o Checker_server -lssl -lcrypto -lpthread

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y \
    iputils-ping \
    libssl3t64 \
    libstdc++6 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Le serveur tourne avec un utilisateur sans privilèges (pas root).
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin checker

WORKDIR /app

COPY --from=builder /app/Checker_server .

# L'interface web va dans un dossier DÉDIÉ : c'est le seul dossier servi par le
# serveur HTTP. data/ (clé de chiffrement, données) n'en fait jamais partie.
COPY frontend/ /app/public/

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /app/data \
    && chmod 700 /app/data \
    && chown -R checker:checker /app/data

EXPOSE 8080

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["./Checker_server"]
