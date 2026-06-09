package com.metanobr.security;

import jakarta.persistence.Convert;

/**
 * TRECHO DE EXEMPLO — como aplicar a criptografia na entidade Incident ja existente.
 *
 * No MetanoBR, o campo "notes" e o "rawPayload" de um incidente podem conter
 * informacoes sensiveis: localizacao exata de uma falha em refinaria, dados do
 * sensor, ou observacoes que identificam o responsavel pela emissao. Esses campos
 * sao os candidatos naturais a criptografia em repouso.
 *
 * Basta adicionar a anotacao @Convert no campo. Nenhuma outra mudanca e necessaria
 * nos Services, Controllers ou DTOs — a criptografia fica transparente para o resto
 * da aplicacao.
 *
 * Exemplo (dentro da classe Incident.java do projeto):
 *
 *     @Entity
 *     public class Incident {
 *
 *         @Id @GeneratedValue
 *         private UUID id;
 *
 *         private Double latitude;
 *         private Double longitude;
 *         private Double ch4ConcentrationPpb;
 *
 *         // >>> CAMPO SENSIVEL: cifrado automaticamente no banco <<<
 *         @Convert(converter = EncryptedStringConverter.class)
 *         @Column(columnDefinition = "TEXT")
 *         private String notes;
 *
 *         // ... demais campos
 *     }
 *
 * Resultado:
 *  - No codigo Java: incident.getNotes() devolve "Deteccao proxima a uma refinaria"
 *  - No banco de dados: a coluna "notes" guarda algo como
 *      "k3Jd9f...Q==" (Base64 do IV + cifra), ilegivel sem a chave.
 */
public class IncidentEncryptedFieldExample {
    // Esta classe serve apenas como documentacao do uso.
    // O codigo real fica na entidade Incident do projeto.
    private IncidentEncryptedFieldExample() {}
}
