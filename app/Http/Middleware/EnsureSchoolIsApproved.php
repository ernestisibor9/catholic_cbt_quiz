<?php

namespace App\Http\Middleware;

use App\Models\School;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureSchoolIsApproved
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = auth('api')->user();

        // Ensure the school administrator is linked to a school
        if (!$user || !$user->school_id) {
            return response()->json([
                'status' => 'error',
                'message' => 'No school is associated with this account.',
            ], 403);
        }

        // Get the school belonging to the authenticated user
        $school = School::find($user->school_id);

        if (!$school) {
            return response()->json([
                'status' => 'error',
                'message' => 'School account not found.',
            ], 404);
        }

        // Block access until the school is approved
        if ($school->approval_status !== 'approved') {

            $message = $school->approval_status === 'pending'
                ? 'Your school account is awaiting approval from your diocese.'
                : 'Your school account has not been approved. Please contact your diocese.';

            return response()->json([
                'status' => 'error',
                'message' => $message,
                'approval_status' => $school->approval_status,
            ], 403);
        }

        return $next($request);
    }
}
