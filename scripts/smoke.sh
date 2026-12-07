#!/bin/bash
NET=suricata-lab_default
run() { docker run --rm --network $NET nicolaka/netshoot "$@"; }
echo "normal:"; run curl -s -o /dev/null -w "%{http_code}\n" http://juice-shop:3000/
echo "sqli login:"; run curl -s -o /dev/null -w "%{http_code}\n" -X POST http://juice-shop:3000/rest/user/login -H "Content-Type: application/json" -d "{\"email\":\"' OR 1=1--\",\"password\":\"x\"}"
echo "union select:"; run curl -s -o /dev/null -w "%{http_code}\n" -G http://juice-shop:3000/rest/products/search --data-urlencode "q=x')) UNION SELECT * FROM Users--"
echo "xss:"; run curl -s -o /dev/null -w "%{http_code}\n" -G http://juice-shop:3000/rest/products/search --data-urlencode "q=<script>alert(1)</script>"
