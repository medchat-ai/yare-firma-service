# yare-firma-service

Servicio independiente para firmar y verificar PDFs con certificados `.p12` (FirmaEC).
Sin estado: no guarda certificados, claves ni documentos.

## Licencia

Este proyecto se distribuye bajo la **GNU Affero General Public License v3.0 o posterior**
(ver [LICENSE](LICENSE)), porque utiliza `firmadigital-libreria` (AGPLv3) e iText 8 (AGPLv3).
Quien interactúe con una instancia modificada por red tiene derecho a recibir su código fuente.
Mantenga este servicio aislado de otros sistemas (comunicación solo por HTTP). Las dependencias
DSS (EUPL 1.2) y Spring/BouncyCastle conservan sus propias licencias. Confirmar con asesoría legal
antes de desplegar en producción.

## Requisitos

- JDK 17+ y Maven 3.8+
- `firmadigital-libreria` instalada en el repositorio Maven local (revisión
  `014b32719ad9d0ead566e9b007ceffbdefcbe0e0`; ver los pasos 3 y 4 del SDD).

## Ejecutar

```powershell
$env:FIRMA_API_KEY = '<clave aleatoria de 32+ caracteres>'
mvn spring-boot:run
```

Por defecto escucha solo en `127.0.0.1:8085`. Use `SERVER_ADDRESS` y `PORT` para cambiarlo y
exponga el servicio únicamente en la red interna, con HTTPS delante (proxy).

### Docker

El `Dockerfile` compila la librería de FirmaEC en una revisión fija (`FIRMADIGITAL_REV`) y el servicio,
y genera una imagen con usuario sin privilegios y healthcheck sobre `/health`.

```powershell
docker build -t yare-firma-service .
docker run --rm -e FIRMA_API_KEY='<clave de 32+ caracteres>' -p 8085:8085 yare-firma-service
```

## Endpoints

Todos requieren el encabezado `X-API-Key`, excepto `GET /health`.

### `POST /sign`

```json
{ "pdfBase64": "...", "p12Base64": "...", "password": "..." }
```

Respuesta `200`: `{ "signedPdfBase64": "...", "signature": { ... } }`. El servicio verifica la firma
generada antes de responder.

**Firma visible con QR (opcional).** Agregue `visibleSignature` para dibujar, antes de firmar, un recuadro con
el QR y el nombre del firmante (tomado del certificado). Al quedar dentro del documento, la firma lo cubre.

```json
{ "...": "...", "visibleSignature": { "qrContent": "https://<dominio>/verify/<id>" } }
```

- `qrContent` (obligatorio): URL `http(s)` de hasta 1000 caracteres. Use un identificador opaco, sin datos personales.
- Sin posición, el recuadro va en la **última página**, abajo a la derecha: 36 pt desde el borde derecho,
  72 pt desde el borde inferior, 220 × 90 pt. Los documentos deben dejar libre esa zona.
- Opcionales: `page` (por defecto la última) y, juntos, `x`, `y`, `width`, `height` (en puntos, origen abajo a
  la izquierda). Si faltan algunos, no son válidos o el recuadro sale de la página: `400 invalid_request`.

### `POST /verify`

```json
{ "pdfBase64": "..." }
```

Respuesta `200`: `{ "hasSignatures": true, "allValid": true, "signatures": [ ... ] }`.
Comprueba integridad, cobertura del documento completo, firmante y vigencia del certificado.
**No valida la cadena de confianza ni la revocación** del certificado.

### Errores

`{ "error": "<codigo>", "message": "..." }` con `400 invalid_request`, `401 unauthorized`,
`413 payload_too_large`, `422 invalid_certificate | certificate_expired | invalid_pdf | signing_failed`,
`500 internal_error`.

## Seguridad

- La API key se compara con SHA-256 + comparación de tiempo constante; sin ella el servicio no arranca.
- No se registran cuerpos de petición, claves ni mensajes de error de las librerías.
- El `.p12` y la clave solo existen en memoria durante la firma y se borran al terminar.
- Enviar siempre por canal cifrado (HTTPS interno). No exponer el servicio a internet.

## Pruebas

```powershell
mvn test
```
