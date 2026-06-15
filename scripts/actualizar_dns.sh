#!/bin/bash
# Actualiza DuckDNS con la IP pública actual
# Ejecutar en el servidor cada vez que arranque

DOMINIO="vpn-robert"
TOKEN="f05e66da-d917-4d33-8b86-cf859b5ba696"

echo "url=https://www.duckdns.org/update?domains=${DOMINIO}&token=${TOKEN}&ip=" | curl -k -o ~/vpn-proyecto/scripts/duck.log -K -
echo ""
echo "[DNS] Dominio actualizado: ${DOMINIO}.duckdns.org"
cat ~/vpn-proyecto/scripts/duck.log
