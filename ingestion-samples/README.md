# Aster ingestion samples
These are fictional documents. Sign in as Aster Tenant Admin. In Ingestion, choose one of the first four PDFs, enter the fields below and click Upload & Index. Test from a fresh chat with a matching user once search indexing is complete. The fifth PDF needs the API for section permissions.

## aster-library.pdf

Document ID `aster-library` | Department `general` | Type `handbook` | Source Policy ID `aster-general-employee`

How many books can an employee borrow at once from the Aster campus library? Expected answer is 6 books.

## aster-mentoring.pdf

Document ID `aster-mentoring` | Department `hr` | Type `runbook` | Source Policy ID `aster-hr-team`

When does HR send the first Juniper feedback survey? Expected answer is 18 days after the introduction meeting.

## aster-fellowship.pdf

Document ID `aster-fellowship` | Department `hr` | Type `memo` | Source Policy ID `aster-hr-manager`

How many funded places does the Linden fellowship panel have for spring? Expected answer is 7 funded places.

## aster-builds.pdf

Document ID `aster-builds` | Department `engineering` | Type `runbook` | Source Policy ID `aster-engineering-team`

How long does the Atlas build lab keep test summaries? Expected answer is 32 days.

## aster-orchard.pdf

Document ID `aster-orchard` | Department `hr` | Type `handbook` | Source Policy ID `aster-general-employee`

How many voting seats are on the Orchard learning day review committee? Expected answer is 5 voting seats.

Use the ingestion API with this additional multipart field. The web form alone applies the source policy to the whole file.

```
section_policies_json={"HR COORDINATION": "aster-hr-team", "MANAGER REVIEW": "aster-hr-manager"}
```

Aster Engineering Engineer can read registration. Aster HR Employee can also read the welcome pack count. Only Aster HR Manager among these three should see the voting seat count.
