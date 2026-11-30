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

import com.itextpdf.io.font.constants.StandardFonts;
import com.itextpdf.io.image.ImageDataFactory;
import com.itextpdf.kernel.colors.ColorConstants;
import com.itextpdf.kernel.font.PdfFont;
import com.itextpdf.kernel.font.PdfFontFactory;
import com.itextpdf.kernel.geom.Rectangle;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfPage;
import com.itextpdf.kernel.pdf.PdfReader;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.kernel.pdf.StampingProperties;
import com.itextpdf.kernel.pdf.canvas.PdfCanvas;
import com.itextpdf.layout.Canvas;
import com.itextpdf.layout.element.Paragraph;
import ec.gob.firmadigital.libreria.utils.QRCode;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Dibuja el recuadro visible (QR + datos del firmante) como contenido de la pagina antes de firmar,
 * de modo que la firma criptografica lo cubra.
 */
@Component
public class VisibleSignatureStamper {
    static final float DEFAULT_WIDTH = 220f;
    static final float DEFAULT_HEIGHT = 90f;
    static final float DEFAULT_MARGIN_RIGHT = 36f;
    static final float DEFAULT_MARGIN_BOTTOM = 72f;
    static final int MAX_QR_CONTENT = 1000;
    private static final ZoneId ZONE = ZoneId.of("America/Guayaquil");
    private static final DateTimeFormatter DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    public record Spec(String qrContent, Integer page, Float x, Float y, Float width, Float height) {
    }

    /** Valida el bloque sin tocar el PDF. Debe llamarse antes de usar secretos. */
    public void validate(Spec spec) {
        if (spec.qrContent() == null || spec.qrContent().isBlank() || spec.qrContent().length() > MAX_QR_CONTENT) {
            throw invalid("visibleSignature.qrContent es obligatorio (maximo " + MAX_QR_CONTENT + " caracteres).");
        }
        try {
            URI uri = URI.create(spec.qrContent());
            String scheme = uri.getScheme();
            if (!("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme)) || uri.getHost() == null) {
                throw invalid("visibleSignature.qrContent debe ser una URL http(s).");
            }
        } catch (IllegalArgumentException e) {
            throw invalid("visibleSignature.qrContent debe ser una URL http(s).");
        }
        int given = count(spec.x()) + count(spec.y()) + count(spec.width()) + count(spec.height());
        if (given != 0 && given != 4) {
            throw invalid("x, y, width y height se envian juntos o ninguno.");
        }
        if (given == 4 && (spec.width() <= 0 || spec.height() <= 0 || spec.x() < 0 || spec.y() < 0)) {
            throw invalid("Posicion o tamano invalidos.");
        }
        if (spec.page() != null && spec.page() < 1) {
            throw invalid("visibleSignature.page debe ser 1 o mayor.");
        }
    }

    public byte[] stamp(byte[] pdf, Spec spec, String signerName) {
        validate(spec);
        try (PdfReader reader = new PdfReader(new ByteArrayInputStream(pdf));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            PdfDocument document = new PdfDocument(reader, new PdfWriter(out),
                new StampingProperties().useAppendMode());
            int pages = document.getNumberOfPages();
            int pageNumber = spec.page() == null ? pages : spec.page();
            if (pageNumber > pages) {
                document.close();
                throw invalid("visibleSignature.page excede el numero de paginas (" + pages + ").");
            }
            PdfPage page = document.getPage(pageNumber);
            Rectangle size = page.getPageSize();
            Rectangle box = resolveBox(spec, size);
            if (box.getLeft() < size.getLeft() || box.getBottom() < size.getBottom()
                || box.getRight() > size.getRight() || box.getTop() > size.getTop()) {
                document.close();
                throw invalid("El recuadro de la firma queda fuera de la pagina.");
            }
            draw(document, page, box, spec.qrContent(), signerName);
            document.close();
            return out.toByteArray();
        } catch (FirmaException e) {
            throw e;
        } catch (Exception e) {
            throw new FirmaException(HttpStatus.UNPROCESSABLE_ENTITY, "invalid_pdf",
                "No se pudo agregar la firma visible al PDF.");
        }
    }

    static Rectangle resolveBox(Spec spec, Rectangle pageSize) {
        if (spec.x() != null) {
            return new Rectangle(spec.x(), spec.y(), spec.width(), spec.height());
        }
        float x = pageSize.getRight() - DEFAULT_MARGIN_RIGHT - DEFAULT_WIDTH;
        float y = pageSize.getBottom() + DEFAULT_MARGIN_BOTTOM;
        return new Rectangle(x, y, DEFAULT_WIDTH, DEFAULT_HEIGHT);
    }

    private static void draw(PdfDocument document, PdfPage page, Rectangle box, String qrContent, String signerName)
        throws Exception {
        PdfFont regular = PdfFontFactory.createFont(StandardFonts.HELVETICA);
        PdfFont bold = PdfFontFactory.createFont(StandardFonts.HELVETICA_BOLD);
        PdfCanvas canvas = new PdfCanvas(page.newContentStreamAfter(), page.getResources(), document);

        canvas.saveState().setStrokeColor(ColorConstants.GRAY).setLineWidth(0.5f)
            .rectangle(box.getLeft(), box.getBottom(), box.getWidth(), box.getHeight()).stroke().restoreState();

        float pad = 4f;
        float qrSize = Math.min(box.getHeight() - 2 * pad, box.getWidth() / 2f);
        int px = Math.max(64, (int) (qrSize * 4));
        byte[] png = QRCode.generateQR(qrContent, px, px);
        canvas.addImageFittedIntoRectangle(ImageDataFactory.create(png),
            new Rectangle(box.getLeft() + pad, box.getBottom() + (box.getHeight() - qrSize) / 2f, qrSize, qrSize),
            false);

        float textLeft = box.getLeft() + pad + qrSize + pad;
        Rectangle textRect = new Rectangle(textLeft, box.getBottom() + pad,
            box.getRight() - pad - textLeft, box.getHeight() - 2 * pad);
        String name = signerName.length() > 60 ? signerName.substring(0, 57) + "..." : signerName;
        String date = ZonedDateTime.now(ZONE).format(DATE);
        try (Canvas text = new Canvas(canvas, textRect)) {
            text.add(new Paragraph("Firmado electr\u00f3nicamente por:").setFont(regular).setFontSize(6.5f)
                .setMargin(0));
            text.add(new Paragraph(name).setFont(bold).setFontSize(8f).setMargin(0).setMarginBottom(2));
            text.add(new Paragraph("Fecha: " + date).setFont(regular).setFontSize(6.5f).setMargin(0));
            text.add(new Paragraph("Escanee el QR para verificar.").setFont(regular).setFontSize(6f)
                .setMargin(0));
        }
        canvas.release();
    }

    private static int count(Float value) {
        return value == null ? 0 : 1;
    }

    private static FirmaException invalid(String message) {
        return new FirmaException(HttpStatus.BAD_REQUEST, "invalid_request", message);
    }
}
