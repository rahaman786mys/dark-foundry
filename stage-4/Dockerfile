# Exposure stage 4: one process, standard library only, no outbound network at run time.
FROM python:3.12-alpine

WORKDIR /app
COPY app.py rules.py dashboard.py ./

# The journal lives on the container filesystem, which Docker keeps across a restart.
RUN mkdir -p /app/data
ENV PORT=8080 DATA_DIR=/app/data
EXPOSE 8080

CMD ["python", "-u", "app.py"]

