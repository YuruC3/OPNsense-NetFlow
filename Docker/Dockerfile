FROM alpine:latest

RUN apk update && \
    apk add python3 py3-pip su-exec curl wget unzip gcc musl-dev python3-dev && \
    mkdir -p /netflowParser

WORKDIR /netflowParser

# Collector code (sflow.py / netflow_v5.py parsers, INFLUXDB.py main loop)
COPY ./Code/* /netflowParser/
COPY ./entrypoint.sh /entrypoint.sh
COPY ./updateIP2Lbin.sh /netflowParser/

RUN chmod +x /entrypoint.sh

RUN python3 -m venv venv && \
    /netflowParser/venv/bin/python3 -m pip install --upgrade pip && \
    /netflowParser/venv/bin/pip3 install -r requirements.txt

# Set user. No need for root past this point
# USER "${USER}"

ENTRYPOINT ["/entrypoint.sh"]

# NetFlow v5 + sFlow v5 listeners
EXPOSE 2055/udp
EXPOSE 6343/udp

CMD ["/netflowParser/venv/bin/python3", "/netflowParser/INFLUXDB.py"]
