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

import ec.gob.firmadigital.libreria.sign.DigestAlgorithm;
import ec.gob.firmadigital.libreria.sign.PrivateKeySigner;
import ec.gob.firmadigital.libreria.sign.pdf.PadesBasicSigner;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfName;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.signatures.PdfPKCS7;
import com.itextpdf.signatures.SignatureUtil;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Properties;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

@Service
public class SigningService {

    private final VisibleSignatureStamper stamper;

    public SigningService(VisibleSignatureStamper stamper) {
        this.stamper = stamper;
    }

    public SignResult sign(byte[] pdf, byte[] pkcs12, char[] password) {
        return sign(pdf, pkcs12, password, null);
    }

    public SignResult sign(byte[] pdf, byte[] pkcs12, char[] password, VisibleSignatureStamper.Spec visible) {
        if (visible != null) {
            stamper.validate(visible);
        }
        Identity identity = loadIdentity(pkcs12, password);
        if (visible != null) {
            pdf = stamper.stamp(pdf, visible, commonName((X509Certificate) identity.chain()[0]));
        }
        byte[] signedPdf;
        try {
            PrivateKeySigner keySigner = new PrivateKeySigner(identity.privateKey(), DigestAlgorithm.SHA256);
            signedPdf = new PadesBasicSigner(keySigner)
                .sign(new ByteArrayInputStream(pdf), identity.privateKey(), identity.chain(), new Properties());
        } catch (Exception e) {
            throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "signing_failed",
                "No se pudo firmar el PDF. Verifique que el archivo sea un PDF válido.");
        }

        VerificationResult check = verify(signedPdf);
        if (check.signatures().isEmpty() || !check.signatures().get(check.signatures().size() - 1).integrityValid()) {
            throw new FirmaException(HttpStatus.INTERNAL_SERVER_ERROR, "post_sign_verification_failed",
                "La firma generada no superó la verificación.");
        }
        return new SignResult(signedPdf, check.signatures().get(check.signatures().size() - 1));
    }

    public VerificationResult verify(byte[] pdf) {
        try (PdfDocument document = new PdfDocument(new PdfReader(new ByteArrayInputStream(pdf)))) {
            SignatureUtil util = new SignatureUtil(document);
            List<SignatureInfo> signatures = new ArrayList<>();
            for (String name : util.getSignatureNames()) {
                signatures.add(describe(util, name));
            }
            return new VerificationResult(signatures);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_pdf",
                "El archivo no es un PDF legible.");
        }
    }

    private static SignatureInfo describe(SignatureUtil util, String name) throws GeneralSecurityException {
        PdfPKCS7 pkcs7 = util.readSignatureData(name);
        PdfName subFilter = util.getSignatureDictionary(name).getAsName(PdfName.SubFilter);
        X509Certificate signer = pkcs7.getSigningCertificate();
        boolean integrity;
        try {
            integrity = pkcs7.verifySignatureIntegrityAndAuthenticity();
        } catch (GeneralSecurityException e) {
            integrity = false;
        }
        Instant now = Instant.now();
        boolean validNow = signer != null
            && !now.isBefore(signer.getNotBefore().toInstant())
            && !now.isAfter(signer.getNotAfter().toInstant());
        return new SignatureInfo(
            name,
            integrity,
            util.signatureCoversWholeDocument(name),
            subFilter == null ? null : subFilter.getValue(),
            signer == null ? null : signer.getSubjectX500Principal().getName(),
            signer == null ? null : signer.getIssuerX500Principal().getName(),
            signer == null ? null : signer.getNotBefore().toInstant(),
            signer == null ? null : signer.getNotAfter().toInstant(),
            validNow);
    }

    private static Identity loadIdentity(byte[] pkcs12, char[] password) {
        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(new ByteArrayInputStream(pkcs12), password);

            String keyAlias = null;
            Enumeration<String> aliases = keyStore.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (keyStore.isKeyEntry(alias)) {
                    if (keyAlias != null) {
                        throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_certificate",
                            "El .p12 contiene más de una clave privada.");
                    }
                    keyAlias = alias;
                }
            }
            if (keyAlias == null) {
                throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_certificate",
                    "El .p12 no contiene una clave privada.");
            }
            if (!(keyStore.getKey(keyAlias, password) instanceof PrivateKey privateKey)) {
                throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_certificate",
                    "No se pudo leer la clave privada del .p12.");
            }
            Certificate[] chain = keyStore.getCertificateChain(keyAlias);
            if (chain == null || chain.length == 0) {
                throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_certificate",
                    "El .p12 no contiene cadena de certificados.");
            }
            X509Certificate leaf = (X509Certificate) chain[0];
            Instant now = Instant.now();
            if (now.isBefore(leaf.getNotBefore().toInstant()) || now.isAfter(leaf.getNotAfter().toInstant())) {
                throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "certificate_expired",
                    "El certificado está vencido o aún no es válido.");
            }
            return new Identity(privateKey, chain);
        } catch (FirmaException e) {
            throw e;
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_certificate",
                "No se pudo abrir el .p12: archivo inválido o clave incorrecta.");
        }
    }

    private static String commonName(X509Certificate certificate) {
        try {
            for (javax.naming.ldap.Rdn rdn : new javax.naming.ldap.LdapName(
                certificate.getSubjectX500Principal().getName()).getRdns()) {
                if ("CN".equalsIgnoreCase(rdn.getType())) {
                    return rdn.getValue().toString();
                }
            }
        } catch (javax.naming.InvalidNameException e) {
            // se usa el subject completo
        }
        return certificate.getSubjectX500Principal().getName();
    }

    private record Identity(PrivateKey privateKey, Certificate[] chain) {
    }

    public record SignResult(byte[] signedPdf, SignatureInfo signature) {
    }

    public record VerificationResult(List<SignatureInfo> signatures) {
    }

    public record SignatureInfo(
        String name,
        boolean integrityValid,
        boolean coversWholeDocument,
        String subFilter,
        String signerSubject,
        String signerIssuer,
        Instant certificateNotBefore,
        Instant certificateNotAfter,
        boolean certificateValidNow) {
    }
}
