# Módulo de Cibersegurança — MetanoBR

Este módulo integra ao projeto **MetanoBR** (Global Solution 2026.1 — Engenharia de Software, FIAP) um conjunto enxuto e essencial de práticas de cibersegurança, conforme a atividade da disciplina de Cibersegurança (Prof. MSc. Oerton Fernandes).

A entrega completa está descrita no documento técnico `MetanoBR_Modulo_Ciberseguranca.docx`. Este README resume **como a segurança foi integrada ao projeto** e como rodar a implementação prática.

---

## 1. Como a segurança foi integrada ao MetanoBR

O MetanoBR detecta emissões de metano por satélite, identifica a fonte, prescreve um plano de ação e verifica a redução — emitindo créditos de carbono auditáveis. Como a solução transforma dados ambientais em decisões financeiras e regulatórias, **a integridade e a confidencialidade desses dados são o ativo central**. A segurança foi integrada em três frentes:

### Identificação de riscos (STRIDE)
Mapeamos as ameaças sobre os ativos críticos (API Spring Boot, banco de dados, pipeline de telemetria/IA e app mobile) usando STRIDE: Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service e Elevation of Privilege.

### Controles de segurança definidos
| # | Controle | Ameaça mitigada |
|---|----------|-----------------|
| C1 | Criptografia (TLS em trânsito + AES-256 em repouso) | Information Disclosure, Tampering |
| C2 | Controle de acesso IAM com JWT | Spoofing, Elevation of Privilege |
| C3 | Validação de entrada + camada Exception | Tampering, Information Disclosure |
| C4 | Logs de auditoria e monitoramento | Repudiation, Denial of Service |
| C5 | Backup e política de recuperação | Denial of Service |

O diagrama de onde cada controle se aplica está no documento técnico (`diagrama_seguranca.png`).

### Implementação prática (hands-on)
Implementamos o controle **C1 — criptografia de campo sensível em repouso**. O campo `notes` da entidade `Incident` (que pode conter localização exata de falhas, dados de sensor ou identificação do responsável) é cifrado com **AES-256-GCM** antes de ir para o banco e decifrado automaticamente na leitura, de forma transparente para o resto da aplicação.

---

## 2. Estrutura do módulo

```
security-module/
└── src/main/java/com/metanobr/security/
    ├── AesGcmCipher.java                  # cifra/decifra AES-256-GCM
    ├── EncryptedStringConverter.java      # AttributeConverter JPA (cifra automático)
    ├── IncidentEncryptedFieldExample.java # como aplicar na entidade Incident
    └── CryptoDemo.java                     # demonstração executável (gera a evidência)
```

## 3. Como aplicar no backend (Spring Boot)

Anote o campo sensível da entidade com o converter — nenhuma outra mudança é necessária:

```java
@Convert(converter = EncryptedStringConverter.class)
@Column(columnDefinition = "TEXT")
private String notes;
```

No código Java o campo continua sendo uma `String` normal. No banco, a coluna passa a guardar apenas o texto cifrado em Base64.

A chave AES é lida da variável de ambiente `METANOBR_CRYPTO_KEY` (256 bits em Base64) e **nunca** é escrita no código. Para gerar uma chave:

```bash
java -cp out com.metanobr.security.AesGcmCipher   # use AesGcmCipher.generateKey()
```

## 4. Como rodar a demonstração (evidência)

```bash
cd security-module
javac -d out src/main/java/com/metanobr/security/AesGcmCipher.java \
              src/main/java/com/metanobr/security/CryptoDemo.java
java -cp out com.metanobr.security.CryptoDemo
```

Saída esperada (resumo): a nota original é cifrada, mostra-se o valor que vai para o banco, decifra-se de volta, comprova-se que duas cifragens do mesmo texto são diferentes (IV aleatório) e que adulterar a cifra é detectado e bloqueado pelo modo GCM. A evidência completa está em `evidencia_terminal.png`.

## 5. Conexão com os ODS

- **ODS 13 — Ação Climática:** dados confiáveis para orientar a redução de emissões.
- **ODS 9 — Indústria, Inovação e Infraestrutura:** plataforma digital resiliente.
- **ODS 16 — Instituições Eficazes:** dados auditáveis e rastreáveis para a fiscalização ambiental.

---

## Integrantes

| Integrante | RM |
|------------|-----|
| Leonardo Rocha Scarpitta | 555460 |
| Gustavo Morais Ildefonso | 554972 |
| Murilo Justi Rodrigues | 554512 |
| Vitor Alves Titus Eskes | 555137 |
