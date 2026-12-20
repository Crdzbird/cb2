# Changelog

## 0.5.0

The first version: exchange a JWT for a cb2 token, issue cb2 access tokens
with introspection and a key list, and hand out a JWT. `Bridge` does all of
it through one object, has the settings of Google, Auth0, Entra and
Keycloak, and takes a function that changes a token on the way.
