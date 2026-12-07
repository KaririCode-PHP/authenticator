# Handoff — kariricode/authenticator 4.2.0 (2026-10-01)

> Executed: the merge of prompt 1 shipped in 5.0.0 under AU 8800–8899 instead
> of 8500–8599 (ADR-012). The text below is kept as it was handed off.

Three prompts to run in other chats. Each one is self-contained; attach the
files it names.

---

## 1. KC Authenticator chat — merge into one package (ADR-010)

Attach: `kariricode-authenticator-v4.2.0-arfa-1.3.tar.gz` (verification layer).

```text
Tarefa: fundir os dois códigos publicados como kariricode/authenticator num pacote só (ADR-010 do tarball anexado).

CONTEXTO
- Este chat tem a camada de LOGIN (AuthenticationManager, providers, hashing, lockout, MFA, sessão, emissão de token, eventos, atributos).
- O tarball anexado (4.2.0) é a camada de VERIFICAÇÃO (extractors HTTP/gRPC/WS, JwtValidator endurecido RFC 8725, ApiKey/Basic/mTLS, adapters PSR-15 e gRPC, RevocationCheckingValidator, ContextPublishingAuthenticator). Gates medidos: 538 testes, PHPStan max 0, Psalm nível 1 0, MSI 92%.
- kariricode/contract 2.11.0 já define Security\Identity (copiada da camada de verificação), Context\ContextStorage e as 6 famílias de exceção.

REGRAS DA FUSÃO (ADR-010)
1. Identity única: Identity\Identity da camada de verificação, que implementa Contract\Security\Identity. Mapear id→subject, tenantId→claims['tid'], email→claims['email'], authenticatedAt→claims['auth_time'] (OIDC Core §2), attributes→claims. Remover ValueObject\Identity.
2. Resultados: ValueObject\AuthenticationResult → LoginResult; AuthenticationStatus → LoginStatus. Result\AuthenticationResult continua sendo o resultado por requisição.
3. JWT: emissão fica em Token/; toda verificação passa por JwtValidator + RevocationCheckingValidator. Implementar Contract\RevocationList sobre JtiBlacklistPair e RevocationNoncePair (isRevoked(jti, sub, iat)).
4. Colisões em Contract/: a camada de verificação já usa Authenticator, Credential, CredentialExtractor, TokenValidator, IdentityProvider (claims→identity), ReplayGuard, RevocationList, AuthenticationObserver, Identity. Renomear o contrato de busca de usuário daqui para UserProvider; resolver qualquer outro nome repetido.
5. Códigos de erro: o pacote é dono de 8400–8599. Mover 7010–7109 para 8500–8599 um a um (7010→8500 … 7109→8599); liberar 7110–7299. Hoje 7000–7299 colide com Template (7000–7099) e CircuitBreaker (7100–7199).
6. Exceções: uma raiz (AuthenticatorException implements Contract\Exception\ExceptionInterface); cada exceção concreta implementa uma família quando houver (Configuration, Runtime, Validation…). 401/403 ainda não têm família — ver o handoff do contract.
7. Spec v4.3.3: composer extra.kariricode.{arfa, asvs, spec}; docblocks com Preconditions/Thread-safety/Side effects/Example/References, sem @package/@author; gates §29.1 (check, psalm, complexity, infection ≥ 80%, security, sbom); citar ASVS 5.0, Top 10:2025 e NIST SP 800-63-4 (a doc atual cita ASVS 4.0, Top 10:2021 e 800-63B de 2017).
8. Versão do pacote fundido: 5.0.0 (quebra para os usuários das duas camadas). O alias Contract\Identity da camada de verificação sai nessa versão.

ENTREGA
- Tarball único do pacote fundido, com gates medidos, ADR de fusão atualizado, SPEC, README de 13 seções e CHANGELOG com tabela de migração das duas camadas.
```

---

## 2. KC Contract chat — gaps found while migrating the authenticator

```text
Tarefa: registrar no kariricode/contract os pontos que a migração do authenticator para a 2.11.0 expôs.

1. Família para 401/403. Nenhuma das seis famílias mapeia para 401 (credencial ausente ou inválida, RFC 9110 §15.5.2) nem para 403 (Authorization). Proposta: Exception\Unauthenticated (borda: 401 + WWW-Authenticate) e Exception\Forbidden (403). Hoje o AuthenticationException do authenticator implementa só ExceptionInterface, e uma borda genérica responde 500.
2. Metadado no composer. O teste de conformidade do contract verifica extra.arfa / extra.asvs, mas a Spec v4.3.3 §4 define extra.kariricode.{arfa, asvs, spec} (o Console já migrou). Alinhar o próprio contract e o teste.
3. Registro de faixas: Authenticator passa a 8400–8599 (8400–8499 verificação, 8500–8599 login após a fusão; os 7010–7109 atuais do KC Authenticator colidem com Template e CircuitBreaker e serão liberados). Colisões que continuam abertas: Router 5100–5159 × DataFlow 5100–5199.
4. Errata do ADR-005: o Security\Identity veio da camada de verificação do authenticator; depois da fusão (ADR-010 do authenticator) a camada de login implementa o mesmo contrato.
5. Publicação: a 2.11.0 precisa estar no Packagist; o authenticator 4.2.0 já exige kariricode/contract ^2.11 e hoje só instala com repositório path/VCS.
```

---

## 3. KC Authorization chat — type against the contract

```text
Tarefa: tirar a dependência direta do kariricode/authenticator e tipar contra KaririCode\Contract\Security\Identity (kariricode/contract ^2.11), como manda o plano da 2.11.0 (SPEC-001 §8.5 do contract).

- Trocar KaririCode\Authenticator\ValueObject\Identity por KaririCode\Contract\Security\Identity em AuthorizationContext, Authorizer, políticas e testes; remover o stand-in tests/Fixture/Identity.php.
- Campos: $identity->id → ->subject; attributes → claims / claim(); tenantId → claim('tid'); email → claim('email'); authenticatedAt → claim('auth_time').
- Middleware/host: ler a identidade de Contract\Context\ContextStorage com find(Identity::class) (o authenticator a publica com ContextPublishingAuthenticator).
- Quando o contract ganhar a família Forbidden, AccessDeniedException passa a implementá-la (borda 403).
- Remover "require": kariricode/authenticator e o repositório path do README.
```
