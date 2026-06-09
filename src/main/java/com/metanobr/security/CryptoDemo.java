package com.metanobr.security;

/**
 * Demonstracao executavel da criptografia de campo sensivel.
 * Simula o que o EncryptedStringConverter faz ao gravar/ler um incidente.
 *
 * Rodar:
 *   javac -d out src/main/java/com/metanobr/security/*.java
 *   java -cp out com.metanobr.security.CryptoDemo
 */
public class CryptoDemo {

    public static void main(String[] args) {
        System.out.println("=== MetanoBR — Demonstracao de criptografia AES-256-GCM ===\n");

        // 1. Gera uma chave AES-256 (em producao viria de variavel de ambiente)
        String chave = AesGcmCipher.generateKey();
        System.out.println("Chave AES-256 (Base64): " + chave + "\n");

        AesGcmCipher cipher = new AesGcmCipher(chave);

        // 2. Dado sensivel de um incidente real do MetanoBR
        String notaOriginal = "Deteccao proxima a refinaria - vazamento na unidade 4, lat -23.55 lng -46.63";
        System.out.println("[APLICACAO]  notes = \"" + notaOriginal + "\"");

        // 3. O que efetivamente vai para o banco de dados
        String noBanco = cipher.encrypt(notaOriginal);
        System.out.println("[BANCO]      notes = \"" + noBanco + "\"");

        // 4. Ao ler, o converter decifra de volta — transparente para a aplicacao
        String lido = cipher.decrypt(noBanco);
        System.out.println("[APLICACAO]  notes (lido) = \"" + lido + "\"\n");

        System.out.println("Mesmo texto, duas cifragens diferentes (IV aleatorio):");
        System.out.println("  1) " + cipher.encrypt(notaOriginal));
        System.out.println("  2) " + cipher.encrypt(notaOriginal) + "\n");

        // 5. Prova da integridade: adulterar a cifra faz a decifragem falhar
        System.out.print("Teste de integridade (adulterando 1 caractere da cifra): ");
        try {
            String adulterado = noBanco.substring(0, noBanco.length() - 2)
                    + (noBanco.endsWith("A") ? "B" : "A") + noBanco.charAt(noBanco.length() - 1);
            cipher.decrypt(adulterado);
            System.out.println("FALHOU - adulteracao nao detectada");
        } catch (Exception e) {
            System.out.println("OK - adulteracao detectada e bloqueada (GCM)");
        }

        System.out.println("\n=== Fim da demonstracao ===");
    }
}
