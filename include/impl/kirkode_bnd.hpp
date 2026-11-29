#pragma once
#ifndef KIR_EXCLUDE_BND
/**
 * \brief Executes an expression and catches any exception.
 * 
 * \note Lambda can be used if '()' operator is added.
 * 
 * \param unsafe: Expression to execute.
 *
 * \return true if the expression succeeds, false if an exception is thrown.
 */
#define K_NOEXCEPT(unsafe) \
/**/([&]() noexcept -> bool { \
/**//**/try { \
/**//**//**/(unsafe); \
/**//**//**/return true; \
/**//**/} catch (...) { \
/**//**//**/return false; \
/**//**/} \
/**/}())

/**
 * \brief Executes an expression and handles any exception with a specified action.
 *
 * \note Lambda can be used if '()' operator is added.
 * 
 * \param unsafe: Expression to execute.
 * \param ecase: Expression to execute if an exception is thrown.
 * 
 * \return true if the expression succeeds, false if an exception is thrown.
 */
#define K_NOEXCEPT_H(unsafe, ecase) \
/**/([&]() noexcept -> bool { \
/**//**/try { \
/**//**//**/(unsafe); \
/**//**//**/return true; \
/**//**/} catch (...) { \
/**//**//**/(ecase); \
/**//**//**/return false; \
/**//**/} \
/**/}())
#endif // KIR_EXCLUDE_BND