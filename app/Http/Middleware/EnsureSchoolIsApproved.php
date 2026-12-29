<?php

namespace App\Http\Middleware;

use App\Models\School;
use App\Models\Learner;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureSchoolIsApproved
{
    public function handle(Request $request, Closure $next): Response
    {
        $user = auth('api')->user();

        if (!$user) {
            return response()->json([
                'status' => 'error',
                'message' => 'Unauthenticated.',
            ], 401);
        }

        // Get school ID based on the authenticated user's role
        if ($user->role === 'learner') {

            // Get the learner record
            $learner = Learner::find($user->learner_id);

            if (!$learner) {
                return response()->json([
                    'status' => 'error',
                    'message' => 'Learner account not found.',
                ], 404);
            }

            $schoolId = $learner->school_id;

        } else {
            // School administrator
            $schoolId = $user->school_id;
        }

        // Ensure the user is linked to a school
        if (!$schoolId) {
            return response()->json([
                'status' => 'error',
                'message' => 'No school is associated with this account.',
            ], 403);
        }

        // Get the school
        $school = School::find($schoolId);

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
