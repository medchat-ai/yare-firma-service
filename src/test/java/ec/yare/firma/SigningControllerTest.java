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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.itextpdf.io.font.constants.StandardFonts;
import com.itextpdf.kernel.font.PdfFontFactory;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.WriterProperties;
import com.itextpdf.kernel.pdf.canvas.PdfCanvas;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest(properties = "firma.api-key=test-api-key-test-api-key-test-api-key")
@AutoConfigureMockMvc
class SigningControllerTest {
    private static final String API_KEY = "test-api-key-test-api-key-test-api-key";
    private static final String MARKER = "FIRMA-SERVICE-CONTENT-ORIGINAL";
    private static final String ALTERED = "FIRMA-SERVICE-CONTENT-ALTERED!";
    private static final char[] PASSWORD = "unit-test-password".toCharArray();

    private static final ObjectMapper JSON = new ObjectMapper();

    @Autowired
    private MockMvc mvc;

    @BeforeAll
    static void registerProvider() {
        java.security.Security.addProvider(new BouncyCastleProvider());
    }

    @Test
    void signThenVerifyDetectsValidAndAlteredDocuments() throws Exception {
        String signedBase64 = signSynthetic();

        mvc.perform(post("/verify").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(Map.of("pdfBase64", signedBase64))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.hasSignatures").value(true))
            .andExpect(jsonPath("$.allValid").value(true))
            .andExpect(jsonPath("$.signatures[0].coversWholeDocument").value(true));

        byte[] signed = Base64.getDecoder().decode(signedBase64);
        byte[] altered = replace(signed, MARKER.getBytes(StandardCharsets.US_ASCII),
            ALTERED.getBytes(StandardCharsets.US_ASCII));
        mvc.perform(post("/verify").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(Map.of("pdfBase64", Base64.getEncoder().encodeToString(altered)))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.allValid").value(false));
    }

    @Test
    void verifyUnsignedPdfReportsNoSignatures() throws Exception {
        mvc.perform(post("/verify").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(Map.of("pdfBase64", Base64.getEncoder().encodeToString(pdf())))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.hasSignatures").value(false))
            .andExpect(jsonPath("$.allValid").value(false));
    }

    @Test
    void rejectsMissingOrWrongApiKey() throws Exception {
        mvc.perform(post("/verify").contentType(MediaType.APPLICATION_JSON).content("{}"))
            .andExpect(status().isUnauthorized());
        mvc.perform(post("/sign").header("X-API-Key", "incorrecta").contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void wrongCertificatePasswordReturns422WithoutLeakingDetails() throws Exception {
        String body = JSON.writeValueAsString(Map.of(
            "pdfBase64", Base64.getEncoder().encodeToString(pdf()),
            "p12Base64", Base64.getEncoder().encodeToString(pkcs12(Instant.now().plusSeconds(3600))),
            "password", "clave-incorrecta"));
        mvc.perform(post("/sign").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isUnprocessableEntity())
            .andExpect(jsonPath("$.error").value("invalid_certificate"));
    }

    @Test
    void expiredCertificateIsRejected() throws Exception {
        String body = JSON.writeValueAsString(Map.of(
            "pdfBase64", Base64.getEncoder().encodeToString(pdf()),
            "p12Base64", Base64.getEncoder().encodeToString(pkcs12(Instant.now().minusSeconds(60))),
            "password", new String(PASSWORD)));
        mvc.perform(post("/sign").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isUnprocessableEntity())
            .andExpect(jsonPath("$.error").value("certificate_expired"));
    }

    @Test
    void invalidBase64AndMissingFieldsReturn400() throws Exception {
        mvc.perform(post("/verify").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content("{\"pdfBase64\":\"***\"}"))
            .andExpect(status().isBadRequest());
        mvc.perform(post("/sign").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content("{\"pdfBase64\":\"AAAA\"}"))
            .andExpect(status().isBadRequest());
    }

    @Test
    void signWithVisibleQrKeepsSignatureValidAndDrawsQrOnLastPage() throws Exception {
        String signed = signWithVisible(Map.of("qrContent", "https://yare.example/verify/abc123"));

        mvc.perform(post("/verify").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                .content(JSON.writeValueAsString(Map.of("pdfBase64", signed))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.allValid").value(true))
            .andExpect(jsonPath("$.signatures[0].coversWholeDocument").value(true));

        try (PdfDocument document = new PdfDocument(
            new PdfReader(new java.io.ByteArrayInputStream(Base64.getDecoder().decode(signed))))) {
            org.junit.jupiter.api.Assertions.assertFalse(
                document.getPage(1).getResources().getResource(com.itextpdf.kernel.pdf.PdfName.XObject).isEmpty());
        }
    }

    @Test
    void defaultVisibleSignaturePositionIsBottomRightOfPage() {
        com.itextpdf.kernel.geom.Rectangle a4 = com.itextpdf.kernel.geom.PageSize.A4;
        com.itextpdf.kernel.geom.Rectangle box = VisibleSignatureStamper.resolveBox(
            new VisibleSignatureStamper.Spec("https://x.example/v/1", null, null, null, null, null), a4);
        org.junit.jupiter.api.Assertions.assertEquals(a4.        getRight() - 42.5f, box.getRight(), 0.01f);
        org.junit.jupiter.api.Assertions.assertEquals(72f, box.getBottom(), 0.01f);
                org.junit.jupiter.api.Assertions.assertEquals(200f, box.getWidth(), 0.01f);
                org.junit.jupiter.api.Assertions.assertEquals(80f, box.getHeight(), 0.01f);
    }

    @Test
    void invalidVisibleSignatureReturns400() throws Exception {
        for (Map<String, Object> visible : java.util.List.<Map<String, Object>>of(
            Map.of("qrContent", "no-es-url"),
            Map.of("qrContent", "https://yare.example/v/1", "x", 10),
            Map.of("qrContent", "https://yare.example/v/1", "page", 5),
            Map.of("qrContent", "https://yare.example/v/1", "x", 500, "y", 800, "width", 220, "height", 90))) {
            mvc.perform(post("/sign").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON)
                    .content(signBody(visible)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_request"));
        }
    }

    private String signBody(Map<String, Object> visible) throws Exception {
        return JSON.writeValueAsString(Map.of(
            "pdfBase64", Base64.getEncoder().encodeToString(pdf()),
            "p12Base64", Base64.getEncoder().encodeToString(pkcs12(Instant.now().plusSeconds(3600))),
            "password", new String(PASSWORD),
            "visibleSignature", visible));
    }

    private String signWithVisible(Map<String, Object> visible) throws Exception {
        MvcResult result = mvc.perform(post("/sign").header("X-API-Key", API_KEY)
                .contentType(MediaType.APPLICATION_JSON).content(signBody(visible)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.signature.integrityValid").value(true))
            .andReturn();
        return JSON.readTree(result.getResponse().getContentAsString()).get("signedPdfBase64").asText();
    }

    private String signSynthetic() throws Exception {
        String body = JSON.writeValueAsString(Map.of(
            "pdfBase64", Base64.getEncoder().encodeToString(pdf()),
            "p12Base64", Base64.getEncoder().encodeToString(pkcs12(Instant.now().plusSeconds(3600))),
            "password", new String(PASSWORD)));
        MvcResult result = mvc.perform(
                post("/sign").header("X-API-Key", API_KEY).contentType(MediaType.APPLICATION_JSON).content(body))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.signature.integrityValid").value(true))
            .andReturn();
        JsonNode node = JSON.readTree(result.getResponse().getContentAsString());
        return node.get("signedPdfBase64").asText();
    }

    private static byte[] pdf() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (PdfDocument document = new PdfDocument(new PdfWriter(out, new WriterProperties().setCompressionLevel(0)))) {
            new PdfCanvas(document.addNewPage())
                .beginText()
                .setFontAndSize(PdfFontFactory.createFont(StandardFonts.HELVETICA), 12)
                .moveText(36, 750)
                .showText(MARKER)
                .endText();
        }
        return out.toByteArray();
    }

    private static byte[] pkcs12(Instant notAfter) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        X500Name subject = new X500Name("CN=Firma Service Test,O=Yare Test");
        Instant notBefore = notAfter.isBefore(Instant.now())
            ? notAfter.minusSeconds(3600) : Instant.now().minusSeconds(60);
        X509Certificate certificate = new JcaX509CertificateConverter().setProvider("BC").getCertificate(
            new JcaX509v3CertificateBuilder(subject, new BigInteger(64, new SecureRandom()).add(BigInteger.ONE),
                Date.from(notBefore), Date.from(notAfter), subject, keyPair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").setProvider("BC").build(keyPair.getPrivate())));
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, PASSWORD);
        store.setKeyEntry("test", keyPair.getPrivate(), PASSWORD, new Certificate[] {certificate});
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        store.store(out, PASSWORD);
        return out.toByteArray();
    }

    private static byte[] replace(byte[] content, byte[] original, byte[] replacement) {
        byte[] result = content.clone();
        for (int start = 0; start <= result.length - original.length; start++) {
            int i = 0;
            while (i < original.length && result[start + i] == original[i]) {
                i++;
            }
            if (i == original.length) {
                System.arraycopy(replacement, 0, result, start, replacement.length);
                return result;
            }
        }
        throw new IllegalStateException("Marcador no encontrado");
    }
}
