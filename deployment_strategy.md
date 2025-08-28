Project Guardian 2.0

My PII redaction solution will run as a Sidecar container next to the main application services. This means it won’t need any changes to the app code – data will automatically flow through the sidecar before leaving the service.

Why Sidecar?
Scalable – scales automatically with services.
Low Latency – redaction happens locally.
Cost Effective – no extra gateway costs.
Easy Integration – no app code changes needed.

Flow
App → Sidecar → Detect & Redact PII → Forward clean data

This ensures sensitive data is masked in real time before it hits logs, APIs, or external systems.