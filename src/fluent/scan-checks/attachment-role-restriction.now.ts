import { ScriptOnlyCheck } from '@servicenow/sdk/core'

export const attachmentRoleRestrictionCheck = ScriptOnlyCheck({
    $id: Now.ID['nowisor-attachment-role-restriction'],
    name: 'Attachment Role Restriction',
    active: true,
    category: 'security',
    priority: '2',
    shortDescription:
        'Verifies glide.attachment.role is set to a non-public role to restrict who can create attachments',
    description:
        "The glide.attachment.role property controls which role is required to create attachments. It does not control who can download them: the ACLs on sys_attachment or on the parent record do, depending on the access path. When empty or set to 'public', any authenticated session can attach files to records they can read, expanding the malware ingress surface. Verified-real property in all_properties_zurich_patch6.json.",
    resolutionDetails: `Set glide.attachment.role to a non-public role. Choose a role that already exists on your instance and that the people who upload already hold, or create one and grant it first. Users without the role cannot add attachments once the property is set. Pair with glide.attachment.extensions allowlist and antivirus integration. Audit existing attachments via sys_attachment for files uploaded under the unrestricted regime.

Framework mapping:
- NIS2 Article 21§2(i): human resources security, access control policies and asset management — covers which roles may create attachments
- ISO 27001 A.5.34: privacy and protection of PII
- DORA Article 9: ICT risk management framework

Verified-real property against ServiceNow Zurich Patch 6 (dev265484). Empty string and 'public' are both treated as unrestricted by the platform attachment handler.`,
    script: Now.include('../../../scripts/check-attachment-role-restriction.js'),
})
