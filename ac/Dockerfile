FROM alpine:3.20

RUN apk add --no-cache openssl bash coreutils

WORKDIR /ac

COPY openssl/ /ac/openssl/
COPY scripts/ /ac/scripts/

RUN sed -i 's/\r$//' /ac/openssl/*.cnf /ac/scripts/* 2>/dev/null || true && \
    chmod +x /ac/scripts/* 2>/dev/null || true

ENV PATH="/ac/scripts:${PATH}"