# One image for both containers; compose decides what each can reach.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir "PyYAML>=6.0,<7" "textual>=0.80,<9"
# The browser (Playwright Chromium), on by default. It runs in the engine,
# whose only network is the internal one: every page request goes to the
# gateway. Build with --build-arg EVA_BROWSER=0 to leave it out.
ARG EVA_BROWSER=1
ENV EVA_BROWSER=${EVA_BROWSER} PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN if [ "$EVA_BROWSER" = "1" ]; then \
      pip install --no-cache-dir "playwright==1.66.0" && \
      python -m playwright install --with-deps chromium && \
      chmod -R a+rX /ms-playwright; \
    fi
WORKDIR /app
COPY eva /app/eva
RUN useradd --uid 10001 --create-home eva
USER eva
ENTRYPOINT ["python", "-m", "eva", "--root", "/data"]
