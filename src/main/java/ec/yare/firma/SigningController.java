/*
 * Copyright (C) 2026 Yare
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package ec.yare.firma;

import ec.yare.firma.SigningService.SignatureInfo;
import ec.yare.firma.SigningService.SignResult;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class SigningController {
    private final SigningService service;
    private final FirmaProperties properties;

    public SigningController(SigningService service, FirmaProperties properties) {
        this.service = service;
        this.properties = properties;
    }

    public record SignRequest(String pdfBase64, String p12Base64, String password,
                              VisibleSignatureStamper.Spec visibleSignature) {
        // Evita que la clave aparezca en logs si el objeto se imprime.
        @Override
        public String toString() {
            return "SignRequest[redacted]";
        }
    }

    public record SignResponse(String signedPdfBase64, SignatureInfo signature) {
    }

    public record VerifyRequest(String pdfBase64) {
    }

    public record VerifyResponse(boolean hasSignatures, boolean allValid, List<SignatureInfo> signatures) {
    }

    @PostMapping("/sign")
    public SignResponse sign(@RequestBody SignRequest request) {
        if (request == null || isBlank(request.pdfBase64()) || isBlank(request.p12Base64())
            || isBlank(request.password())) {
            throw badRequest("pdfBase64, p12Base64 y password son obligatorios.");
        }
        byte[] pdf = decodePdf(request.pdfBase64());
        byte[] p12 = decode(request.p12Base64(), "p12Base64");
        char[] password = request.password().toCharArray();
        try {
            SignResult result = service.sign(pdf, p12, password, request.visibleSignature());
            return new SignResponse(Base64.getEncoder().encodeToString(result.signedPdf()), result.signature());
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(p12, (byte) 0);
        }
    }

    @PostMapping("/verify")
    public VerifyResponse verify(@RequestBody VerifyRequest request) {
        if (request == null || isBlank(request.pdfBase64())) {
            throw badRequest("pdfBase64 es obligatorio.");
        }
        List<SignatureInfo> signatures = service.verify(decodePdf(request.pdfBase64())).signatures();
        boolean allValid = !signatures.isEmpty()
            && signatures.stream().allMatch(s -> s.integrityValid() && s.coversWholeDocument());
        return new VerifyResponse(!signatures.isEmpty(), allValid, signatures);
    }

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "ok");
    }

    private byte[] decodePdf(String base64) {
        byte[] pdf = decode(base64, "pdfBase64");
        if (pdf.length > properties.maxPdfBytes()) {
            throw new FirmaException(HttpStatus.PAYLOAD_TOO_LARGE, "payload_too_large",
                "El PDF supera el tamaño permitido.");
        }
        return pdf;
    }

    private static byte[] decode(String value, String field) {
        try {
            return Base64.getDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw badRequest(field + " no es base64 válido.");
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }

    private static FirmaException badRequest(String message) {
        return new FirmaException(HttpStatus.BAD_REQUEST, "invalid_request", message);
    }
}
