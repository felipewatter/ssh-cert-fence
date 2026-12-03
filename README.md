<div align="center">

# SSH CertFence

**Controle criptográfico de certificados de usuário OpenSSH Ed25519 — confiança em CA, menor privilégio, revogação declarada e regressões de acesso.**

[![CI](https://github.com/felipewatter/ssh-cert-fence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/ssh-cert-fence/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/felipewatter/ssh-cert-fence)](https://github.com/felipewatter/ssh-cert-fence/releases) [![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)](pyproject.toml) [![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[English README](README.en.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Regras](docs/RULES.md) · [Ameaças](docs/THREAT_MODEL.md) · [Runbook](docs/OPERATIONS.md) · [Validação](docs/VALIDATION.md)

Projeto de segurança defensiva de [Felipe Watter](https://github.com/felipewatter).

</div>

> **Experimental, sem auditoria independente.** Verifica certificados públicos reais com assinatura Ed25519, dentro de um escopo restrito. Não é uma CA, servidor de autenticação, implementação de SSH, leitor de KRL ou substituto do sshd. Não prova posse de chave privada nem autorização efetiva. Política, inventário, baseline, revogações e relógio precisam ser confiáveis por outros meios. Não use a versão de dependência legada disponível no ambiente de testes locais em produção; o pacote exige cryptography 51.x e a CI deve validá-la antes da release.

## 1. O problema operacional

Uma autoridade de certificação pode emitir um certificado válido, mas com autorização excessiva: principals adicionais, janelas de validade extensas, encaminhamento de portas, agente SSH ou origens de rede irrestritas. O fato de uma assinatura ser matematicamente válida não torna confiáveis a CA ou os privilégios concedidos.

O SSH CertFence separa duas perguntas: **a assinatura é válida?** e **o conteúdo corresponde a uma política independente?** A comparação com uma baseline de certificados assinados permite identificar ampliações de acesso ainda que elas permaneçam dentro dos limites máximos do contrato. A ferramenta falha de forma conservadora quando não consegue interpretar uma evidência necessária.

![Exemplo visual de regressão de privilégios](docs/images/regression-example.svg)

## 2. O que diferencia o projeto

- Smallstep CA, Vault e Teleport gerenciam emissão/identidade/acesso; CertFence é um controle independente sobre certificados já emitidos.
- O SSH ReachGuard deste portfólio analisa chaves de `authorized_keys`; aqui o objeto de avaliação é um certificado OpenSSH assinado.
- CertDelta trata X.509; não deve ser confundido com certificados OpenSSH.
- Não há implementação própria de Ed25519: a biblioteca pyca/cryptography realiza o parsing e a verificação da assinatura.

## 3. Arquitetura e fronteiras de confiança

![Arquitetura e fronteiras de confiança](docs/images/architecture.svg)

O arquivo de política é uma fonte independente de fingerprints de CA e contratos. A assinatura cobre os campos anteriores ao campo de assinatura do certificado. Verificar a chave de assinatura embutida só demonstra integridade criptográfica; em seguida, o fingerprint SHA-256 da chave pública deve estar no contrato. O motor não interpreta como autorizadas as declarações de uma CA não aprovada.

### Fluxo de decisão

![Fluxo fail-closed](docs/images/decision-flow.svg)

A saída só é aprovada quando todos os controles modelados estão satisfeitos. Um erro estrutural da política ou da entrada encerra com código 2; certificado inválido é um achado de segurança e encerra com código 1. Os diagramas acima são SVGs versionados em `docs/images/` e também acompanham a distribuição-fonte.

## 4. Controles implementados

| ID | Controle | Resultado de violação |
|---|---|---|
| SCF001 | Inventário exigido e ausência de IDs extras | Bloqueio |
| SCF002 | Formato suportado, assinatura válida, limites estruturais | Bloqueio |
| SCF003 | Fingerprint de CA autorizado por contrato | Bloqueio |
| SCF004 | Validade, duração máxima, tempo restante | Bloqueio |
| SCF005 | Principals explícitos e não vazios, subconjunto autorizado | Bloqueio |
| SCF006 | `source-address` obrigatório, união CIDR IPv4/IPv6 autorizada | Bloqueio |
| SCF007 | Opções críticas suportadas e `force-command` exato | Bloqueio |
| SCF008 | Extensões explicitamente permitidas, sem dados extras | Bloqueio |
| SCF009 | Revogação por CA/serial ou fingerprint de chave do usuário | Bloqueio |
| SCF010 | Serial não zero, unicidade e não reutilização indevida | Bloqueio |
| SCF011 | Ampliação de privileges, alteração de CA/comando ou duração | Bloqueio |
| SCF012 | Atualidade de evidência de revogação | Bloqueio |

Leia [docs/RULES.md](docs/RULES.md) para remediações. Todos os achados são bloqueantes; não são necessariamente vulnerabilidades independentes. Certificados de host, RSA/ECDSA, FIDO e opções desconhecidas são recusados no perfil inicial.

## 5. Instalação

Python 3.11–3.13 testados na matriz planejada. O pacote declara `cryptography>=51.0.0,<52`. Utilize ambientes virtuais e uma fonte de pacotes confiável. A primeira instalação precisa obter dependências; a execução da ferramenta não acessa a rede.

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
ssh-cert-fence --version
```

Após publicação, baixe o wheel da release e confira o SHA-256 com `SHA256SUMS`, obtido por canal confiável. O hash detecta corrupção, mas não prova autoria por si só. O projeto não publica no PyPI automaticamente.

```bash
python -m pip install ./ssh_cert_fence-1.0.0-py3-none-any.whl
```

## 6. Demonstração reproduzível

Os quatro arquivos JSON em `examples/` contêm apenas certificados públicos sintéticos e políticas fictícias. Os pares de chaves de teste foram gerados em memória e não são distribuídos. Os exemplos fixam a avaliação em `1800000000` (Unix UTC), para reprodução independente do dia de execução.

```bash
ssh-cert-fence audit --policy examples/policy.json --candidate examples/baseline.json --at 1800000000
ssh-cert-fence compare --policy examples/policy.json --baseline examples/baseline.json --candidate examples/healthy.json --at 1800000000
ssh-cert-fence compare --policy examples/policy.json --baseline examples/baseline.json --candidate examples/candidate.json --at 1800000000
```

| Cenário | Achados | Exit |
|---|---:|---:|
| Auditoria inicial | 0 | 0 |
| Rotação saudável | 0 | 0 |
| Comparação insegura | 11 | 1 |

No cenário inseguro, um certificado foi adulterado, outro foi assinado por CA não aprovada, um ID obrigatório está ausente, um ID extra foi adicionado e um certificado válido criptograficamente amplia privilégios, usa serial revogado e viola outros controles. Os 12 IDs de regra são exercitados na suíte, inclusive os casos não presentes nesse exemplo.

## 7. Modelo de dados e integração

O contrato é identificado por um nome lógico pseudonimizado, não pelo `key_id` assinado. O operador deve vincular corretamente cada certificado ao contrato correspondente. O arquivo independente de política inclui `contracts`, `revoked_serials`, `revoked_keys`, `revocations_as_of` e `max_revocation_age`.

Trecho de um contrato (fingerprint ilustrativo; use a CA autorizada real apenas em ambiente protegido):

```json
{
  "cas": ["SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
  "principals": ["ops"],
  "networks": ["192.0.2.0/24", "2001:db8::/32"],
  "extensions": ["permit-pty"],
  "force_command": null,
  "max_lifetime": 3600,
  "min_remaining": 60
}
```

A política autoriza apenas um subconjunto exato de principals e a contenção matemática dos CIDRs. A união de duas redes `/25` adjacentes pode cobrir uma `/24`, sem tratar IPv4 como equivalente a IPv6. A validade usa `valid_after <= at < valid_before`. A duração máxima e tempo restante são segundos. `null` exige ausência de comando forçado, enquanto uma string exige igualdade literal; nenhum comando é executado. Serial 0 não é aceito neste perfil, ainda que o formato OpenSSH o permita.

A baseline histórica pode estar expirada, mas deve ter assinatura válida, CA ainda aprovada, IDs completos, serial não zero/único e opções suportadas. As restrições de tempo e revogação atuais são aplicadas ao candidato. A mudança de CA, ampliação de origem, adição de principal/extensão, mudança de comando ou aumento de duração gera SCF011. Reemissão com novo serial e permissões iguais ou menores pode passar. A análise compara o mesmo ID lógico e não afirma que uma credencial foi usada, instalada ou revogada em produção.

### Relatórios

```bash
ssh-cert-fence audit --policy policy.json --candidate inventory.json --format json
ssh-cert-fence compare --policy policy.json --baseline before.json --candidate after.json --format sarif > findings.sarif
```

| Código | Significado |
|---:|---|
| 0 | Sem achados no modelo |
| 1 | Um ou mais achados bloqueantes |
| 2 | Entrada inválida ou não suportada |

A CLI não imprime o corpo do certificado, comandos forçados, `key_id` nem texto arbitrário assinado. IDs de inventário ainda aparecem no relatório. Em automação, trate qualquer saída não zero como bloqueio e mantenha policy/baseline protegidas fora do candidato. Veja [schema completo](docs/SCHEMA.md).

## 8. Limites e segurança

| Recurso | Limite |
|---|---:|
| Arquivo JSON | 4 MiB |
| Contratos / certificados por inventário | 256 |
| Linha de certificado público | 16 KiB |
| Principals / redes por contrato | 64 |
| CAs por contrato | 16 |
| Opções críticas e extensões assinadas | 16 de cada |
| Revogações de serial ou chave | 8.192 de cada |
| Idade máxima de evidência de revogação | 7 dias |

A execução é offline, somente leitura dos arquivos indicados; não executa comandos contidos em certificados, não acessa servidores nem coleta segredos. Não há prova de posse, leitura de KRL, acesso a sshd, confirmação de MFA, PAM, `Match`, configuração de principals, ou verificação de sessão. A origem real da conexão e as restrições adicionais de `sshd_config` não são avaliadas. A lista de revogação declarada não cobre revogação por `key_id` ou prova de completude. Veja [modelo de ameaças](docs/THREAT_MODEL.md) e [runbook](docs/OPERATIONS.md).

## 9. Testes e release

```bash
python -m pip install -e . coverage
python -m unittest discover -s tests -v
python -m coverage run --branch --source=ssh_cert_fence -m unittest discover -s tests
python -m coverage report -m
```

A suíte inclui 70 testes locais aprovados com a biblioteca disponível, 300 mutações aleatórias de certificados e 500 comparações CIDR com oráculo de enumeração, além de fixture de wire format independente do builder. Um teste adicional de interoperabilidade com `ssh-keygen` é obrigatório no Ubuntu CI (não executado localmente, pois o binário está ausente). A validação local foi feita com cryptography 46.0.4 e dados sintéticos; o ambiente não disponibilizou 51.x. Não confunda essa validação com aprovação da versão de dependência exigida. O workflow remoto instala e verifica 51.x, executa a matriz, testa o wheel em venv sem pacotes do sistema e só publica depois de todas as etapas passarem.

O pipeline tem permissões mínimas, Actions fixadas por SHA, controle de concorrência, validação do commit exato da `main`, verificação de colisão de tags, comparação byte a byte de código-fonte nas distribuições e hashes SHA-256. Dependabot acompanha Python e GitHub Actions. O release job é limitado a push na main deste repositório, não publica de PRs ou forks. Consulte [docs/VALIDATION.md](docs/VALIDATION.md) para resultados e limitações.

## 10. Referências técnicas

- [OpenSSH PROTOCOL.certkeys](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.certkeys) — formato e semântica de certificados.
- [RFC 4251](https://www.rfc-editor.org/rfc/rfc4251) — tipos de dados do SSH.
- [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709) — Ed25519 no SSH.
- [OpenBSD sshd_config](https://man.openbsd.org/sshd_config) — configuração real de autenticação e CA.
- [pyca/cryptography — SSH certificates](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/serialization/) — API de verificação.
- [cryptography changelog](https://cryptography.io/en/stable/changelog/) — atualização de dependências e correções.

## 11. Contribuições e licença

[CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE). Licença MIT. Utilize dados sintéticos em issues, testes e pull requests.
