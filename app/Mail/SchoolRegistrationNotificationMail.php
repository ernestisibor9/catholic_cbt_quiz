<?php

namespace App\Mail;

use App\Models\School;
use Illuminate\Bus\Queueable;
use Illuminate\Mail\Mailable;
use Illuminate\Queue\SerializesModels;

class SchoolRegistrationNotificationMail extends Mailable
{
    use Queueable, SerializesModels;

    public function __construct(public School $school)
    {
    }

    public function build()
    {
        return $this->subject('New School Registration Awaiting Approval')
                    ->view('emails.schools.registration-notification');
    }
}
