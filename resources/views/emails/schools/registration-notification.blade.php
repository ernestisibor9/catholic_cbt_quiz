
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>New School Registration</title>
</head>
<body>
    <h2>New School Registration</h2>

    <p>Dear Diocese Education Secretary,</p>

    <p>
        A new school has registered on the Catholic Quiz platform
        and is awaiting your approval.
    </p>

    <h3>School Details</h3>

    <p><strong>School Name:</strong> {{ $school->name }}</p>
    <p><strong>Email:</strong> {{ $school->email }}</p>
    <p><strong>State:</strong> {{ $school->state }}</p>
    <p><strong>LGA:</strong> {{ $school->lga }}</p>
    <p><strong>Registration Date:</strong> {{ $school->created_at }}</p>
    <p><strong>Approval Status:</strong> {{ ucfirst($school->approval_status) }}</p>

    <p>
        Please log in to your diocesan administrator account
        to review this registration and approve or reject the school.
    </p>

    <p>Thank you.</p>
    <p><strong>Catholic Quiz Administration</strong></p>
</body>
</html>
