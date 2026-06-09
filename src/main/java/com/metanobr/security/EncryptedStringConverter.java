package com.metanobr.security;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;

/**
 * Converter JPA que criptografa um campo de String AUTOMATICAMENTE antes de gravar
 * no banco e o decifra ao ler. Basta anotar o campo da entidade com:
 *
 *     @Convert(converter = EncryptedStringConverter.class)
 *     private String notes;
 *
 * Vantagem: nenhuma regra de negocio precisa saber que o dado e cifrado. O campo
 * "notes" continua sendo uma String normal no codigo Java, mas no banco aparece
 * apenas o texto cifrado em Base64. Isso protege a confidencialidade caso o banco
 * seja exposto (ameaca de Information Disclosure na analise STRIDE).
 *
 * A chave e lida da variavel de ambiente METANOBR_CRYPTO_KEY. Em ambiente de
 * desenvolvimento, cai em uma chave de exemplo apenas para facilitar o teste.
 */
@Converter
public class EncryptedStringConverter implements AttributeConverter<String, String> {

    private static final String DEV_KEY = "Y2hhdmUtZGUtZXhlbXBsby1uYW8tdXNhci1lbS1wcm9k";

    private final AesGcmCipher cipher;

    public EncryptedStringConverter() {
        String key = System.getenv("METANOBR_CRYPTO_KEY");
        if (key == null || key.isBlank()) {
            // fallback apenas para desenvolvimento/demonstracao
            key = DEV_KEY;
        }
        this.cipher = new AesGcmCipher(key);
    }

    @Override
    public String convertToDatabaseColumn(String attribute) {
        if (attribute == null) {
            return null;
        }
        return cipher.encrypt(attribute);
    }

    @Override
    public String convertToEntityAttribute(String dbData) {
        if (dbData == null) {
            return null;
        }
        return cipher.decrypt(dbData);
    }
}
