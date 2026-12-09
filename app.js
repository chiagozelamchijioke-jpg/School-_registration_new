// SCHOOL REGISTRATION WEBSITE
// Main application JavaScript

document.addEventListener("DOMContentLoaded", function () {

    console.log("School Registration website loaded successfully.");

    const buttons = document.querySelectorAll("button");

    buttons.forEach(function (button) {

        button.addEventListener("click", function () {

            const name = button.textContent.trim();

            alert(name + " feature is coming soon. We are building it!");

        });

    });

});
