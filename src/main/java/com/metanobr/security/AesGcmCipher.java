package com.metanobr.security;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Serviço de criptografia simétrica AES-256 no modo GCM.
 *
 * GCM (Galois/Counter Mode) é um modo autenticado: além de cifrar, ele garante
 * que o dado não foi adulterado (integridade). Isso é importante no MetanoBR
 * porque protege os dados de telemetria contra manipulacao (ameaca de Tampering
 * identificada na analise STRIDE).
 *
 * Cada operacao gera um IV (vetor de inicializacao) aleatorio de 12 bytes, que e
 * concatenado ao texto cifrado. Assim, dois valores iguais geram cifras diferentes,
 * impedindo analise de padroes.
 */
public class AesGcmCipher {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_LENGTH = 12;          // 96 bits, recomendado para GCM
    private static final int TAG_LENGTH_BITS = 128;   // tag de autenticacao
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SecretKeySpec key;

    /**
     * @param base64Key chave AES-256 (32 bytes) codificada em Base64.
     *                  Em producao, deve vir de variavel de ambiente ou cofre de segredos,
     *                  NUNCA escrita no codigo.
     */
    public AesGcmCipher(String base64Key) {
        byte[] keyBytes = Base64.getDecoder().decode(base64Key);
        if (keyBytes.length != 32) {
            throw new IllegalArgumentException("A chave AES precisa ter 256 bits (32 bytes).");
        }
        this.key = new SecretKeySpec(keyBytes, "AES");
    }

    /** Cifra um texto puro e devolve Base64 de (IV + textoCifrado + tag). */
    public String encrypt(String plainText) {
        try {
            byte[] iv = new byte[IV_LENGTH];
            RANDOM.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] cipherText = cipher.doFinal(plainText.getBytes("UTF-8"));

            // IV vai junto da cifra para permitir a decifragem depois
            ByteBuffer buffer = ByteBuffer.allocate(iv.length + cipherText.length);
            buffer.put(iv);
            buffer.put(cipherText);
            return Base64.getEncoder().encodeToString(buffer.array());
        } catch (Exception e) {
            throw new IllegalStateException("Falha ao cifrar o dado.", e);
        }
    }

    /** Decifra um valor previamente gerado por encrypt(). */
    public String decrypt(String encrypted) {
        try {
            byte[] all = Base64.getDecoder().decode(encrypted);
            ByteBuffer buffer = ByteBuffer.wrap(all);

            byte[] iv = new byte[IV_LENGTH];
            buffer.get(iv);
            byte[] cipherText = new byte[buffer.remaining()];
            buffer.get(cipherText);

            Cipher cipher = Cipher.getInstance(ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            return new String(cipher.doFinal(cipherText), "UTF-8");
        } catch (Exception e) {
            // Se a tag de autenticacao nao bater, o dado foi adulterado: a decifragem falha aqui
            throw new IllegalStateException("Falha ao decifrar (dado invalido ou adulterado).", e);
        }
    }

    /** Utilitario para gerar uma chave AES-256 valida em Base64. */
    public static String generateKey() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }
}
