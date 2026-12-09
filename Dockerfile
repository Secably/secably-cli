FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/Secably/secably-cli" \
      org.opencontainers.image.description="secably CLI: TLS, HTTP security header, DNS and subdomain checks from your terminal" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY secably ./secably
RUN pip install --no-cache-dir ".[dns]" && rm -rf /src

RUN useradd --create-home --uid 10001 secably
USER secably
WORKDIR /home/secably

ENTRYPOINT ["secably"]
CMD ["--help"]
