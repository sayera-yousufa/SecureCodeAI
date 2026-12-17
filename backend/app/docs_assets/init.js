/* Swagger UI 5.36.0 is bundled locally; no CDN or external schema validator. */
window.addEventListener('load', function () {
  window.ui = SwaggerUIBundle({
    url: '/openapi.json',
    dom_id: '#swagger-ui',
    deepLinking: true,
    docExpansion: 'list',
    validatorUrl: null,
    presets: [SwaggerUIBundle.presets.apis],
    requestInterceptor: function (request) {
      var token = sessionStorage.getItem('securecodeai_token');
      if (token && new URL(request.url, location.origin).origin === location.origin) {
        request.headers.Authorization = 'Bearer ' + token;
      }
      return request;
    }
  });
});
