# Supabase para el keyserver
1. Crear proyecto (region cercana, p.ej. sa-east-1 Sao Paulo o us-east-1).
2. SQL Editor -> pegar schema.sql -> Run.
3. Settings -> API: copiar Project URL y service_role key.
4. En Render: env vars SUPABASE_URL y SUPABASE_SERVICE_KEY.
   El servidor NO debe usar anon key: usa service_role (secreto, nunca en la app).
5. Adaptar server.js: reemplazar loadData/saveData por queries a estas tablas
   (keys por key, devices por device_id, insert en reports). Mantener el sobre AES igual.
