
const translations = {

    en: {
        createAccount: "Create account",
        fullName: "Full name",
        email: "Email address",
        password: "Password",
        confirmPassword: "Confirm password",
        haveAccount: "Already have an account?",
        login: "Login",
        welcome: "Welcome back. Sign in to continue.",
        emailOrId: "Email address or User ID",
        forgot: "Forgot password?",
        noAccount: "Don't have an account?",
        dashboardTitle: "Scam awareness dashboard",
        dashboardIntro: "Check suspicious messages and learn how to stay safe.",
        notice: "This tool gives a basic keyword-based warning only. It cannot confirm whether a payment, UPI ID or message is genuine.",
        analyzeTitle: "Message risk checker"
    },

    ta: {
        createAccount: "கணக்கை உருவாக்கு",
        fullName: "முழுப் பெயர்",
        email: "மின்னஞ்சல் முகவரி",
        password: "கடவுச்சொல்",
        confirmPassword: "கடவுச்சொல்லை உறுதிப்படுத்து",
        haveAccount: "ஏற்கனவே கணக்கு உள்ளதா?",
        login: "உள்நுழை",
        welcome: "மீண்டும் வரவேற்கிறோம். தொடர உள்நுழையவும்.",
        emailOrId: "மின்னஞ்சல் அல்லது பயனர் ID",
        forgot: "கடவுச்சொல் மறந்துவிட்டதா?",
        noAccount: "கணக்கு இல்லையா?",
        dashboardTitle: "மோசடி விழிப்புணர்வு டாஷ்போர்டு",
        dashboardIntro: "சந்தேகமான செய்திகளைச் சரிபார்த்து பாதுகாப்பாக இருக்க கற்றுக்கொள்ளுங்கள்.",
        notice: "இது முக்கியச் சொற்களை அடிப்படையாகக் கொண்ட எச்சரிக்கை மட்டுமே. பணப்பரிவர்த்தனை, UPI ID அல்லது செய்தி உண்மையானதா என்பதை உறுதிப்படுத்தாது.",
        analyzeTitle: "செய்தி அபாயச் சரிபார்ப்பு"
    }

};

function applyLanguage(language) {

    const dictionary = translations[language] || translations.en;

    document.documentElement.lang = language;

    document.querySelectorAll("[data-i18n]").forEach(element => {

        const key = element.dataset.i18n;

        if (dictionary[key]) {
            element.textContent = dictionary[key];
        }

    });

}

document.addEventListener("DOMContentLoaded", () => {

    const selector = document.getElementById("languageSelect");

    const savedLanguage =
        localStorage.getItem("scamshield_language") || "en";

    applyLanguage(savedLanguage);

    if (selector) {

        selector.value = savedLanguage;

        selector.addEventListener("change", () => {

            const selected = selector.value;

            localStorage.setItem(
                "scamshield_language",
                selected
            );

            applyLanguage(selected);

        });

    }

});
