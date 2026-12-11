# One image for both containers; compose decides what each can reach.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN pip install --no-cache-dir "PyYAML>=6.0,<7" "textual>=0.80,<9"
WORKDIR /app
COPY hackbot /app/hackbot
RUN useradd --uid 10001 --create-home hackbot
USER hackbot
ENTRYPOINT ["python", "-m", "hackbot", "--root", "/data"]
