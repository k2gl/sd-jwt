# Verifying presentations in an application

Select the trusted issuer verification key independently of the submitted
presentation. Configure the allowed algorithms and expected time behavior for
the protocol that uses the SD-JWT.

When holder binding is required, issue a fresh nonce and keep the intended
audience in your verification session. Pass them into the Key Binding policy:

```php
use K2gl\SdJwt\KeyBinding;
use K2gl\SdJwt\SdJwtVerifier;

$verified = (new SdJwtVerifier())->verifyPresentation(
    $presentation,
    $trustedIssuerKey,
    KeyBinding::required(audience: $expectedAudience, nonce: $issuedNonce),
);

$claims = $verified->claims();
```

Check that the resulting issuer, credential context and claims satisfy your
application's policy. Consume the nonce so the presentation cannot be replayed.
Use `disclosedPaths()` and `undisclosedPaths()` when evaluating which optional
attributes were presented. A required claim must be available before authorizing
an operation that depends on it.

For policies involving array positions, use those paths rather than deriving
original positions from the compacted processed payload. See the
[presentation examples](../README.md#verify-a-presentation-verifier).
