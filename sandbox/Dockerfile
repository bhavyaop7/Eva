# One image for both containers; compose decides what each can reach.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir "PyYAML>=6.0,<7" "textual>=0.80,<9"
# The browser (Debian's Chromium, driven over DevTools by eva/browser/cdp.py;
# no Playwright), on by default. It runs in the engine, whose only network is
# the internal one: every page request goes to the gateway. The container is
# its sandbox, so Chromium's own sandbox is off. Build with
# --build-arg EVA_BROWSER=0 to leave it out.
ARG EVA_BROWSER=1
ENV EVA_BROWSER=${EVA_BROWSER} EVA_CHROME_PATH=/usr/bin/chromium EVA_CHROME_NO_SANDBOX=1
RUN if [ "$EVA_BROWSER" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends chromium fonts-liberation && \
      rm -rf /var/lib/apt/lists/*; \
    fi
WORKDIR /app
COPY eva /app/eva
RUN useradd --uid 10001 --create-home eva
USER eva
ENTRYPOINT ["python", "-m", "eva", "--root", "/data"]
