A rough example of how to do PKCE in rust.  Both server and client code contained in the same executable.

## Execution Requirements
The program expects a Google client id and client secret to be set in the environment.  It may work without the client secret depending on how the client is setup on Google.  This assumes it is a Desktop application.  Theoretically, even though the secret should be secret, it's not an issue in this case.

- See [Google OAUTH2 Docs](https://developers.google.com/identity/protocols/oauth2)

```
export CLIENT_ID="<YOUR_GOOGLE_CLIENT_ID>";
export CLIENT_SECRET="<YOUR_GOOGLE_CLIENT_SECRET>";
```



